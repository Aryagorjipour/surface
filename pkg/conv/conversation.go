package conv

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
)

type carrierState interface {
	carrierState()
}

type carrierLive struct {
	conn transport.Transport
}

func (carrierLive) carrierState() {}

type carrierResumeGap struct {
	until time.Time
	queue []string
}

func (carrierResumeGap) carrierState() {}

type carrierGone struct{}

func (carrierGone) carrierState() {}

// Conversation is one live direct chat.
type Conversation struct {
	id     ConvID
	peer   string
	inbox  chan convCmd
	ctx    context.Context
	cancel context.CancelFunc
	dialer bool
	addr   string
	window time.Duration
	reg    *Registry
	direct DirectDialer

	stateMu   sync.Mutex
	sess      *session.Session
	carrier   carrierState
	lines     []string
	unread    int
	gen       uint64
	quitting  bool
	ended     bool
	bootstrap bool
	budget    time.Time
	groupSink func(peer, payload string) error
}

// AttachReq is the input to [Registry.Attach].
type AttachReq struct {
	// ID is the connect request id.
	ID ConvID
	// Peer is the other identity public key.
	Peer string
	// Sess is the admitted session.
	Sess *session.Session
	// Conn is the live carrier.
	Conn transport.Transport
	// Dialer is true when this side opened the connection.
	Dialer bool
	// Addr is the peer listen address used for resume dials.
	Addr string
}

// ID returns the conversation id.
func (c *Conversation) ID() ConvID { return c.id }

// Peer returns the other identity public key.
func (c *Conversation) Peer() string { return c.peer }

// Hybrid reports whether this live conversation completed wire-v3.
func (c *Conversation) Hybrid() bool {
	if c == nil {
		return false
	}
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return session.Hybrid(c.sess)
}

// LiveWire returns the live codec version, or 0 when no session is attached.
func (c *Conversation) LiveWire() byte {
	if c == nil {
		return 0
	}
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return session.SessionWire(c.sess)
}

// SendText seals line and writes it on the live carrier, or queues it during resume.
func (c *Conversation) SendText(line string) error {
	done := make(chan error, 1)
	select {
	case c.inbox <- cmdSend{line: line, done: done}:
		select {
		case err := <-done:
			return err
		case <-c.ctx.Done():
			return c.ctx.Err()
		}
	case <-c.ctx.Done():
		return c.ctx.Err()
	}
}

// SendGroup seals a group payload on the live carrier.
// Unlike SendText, it does not queue during resume and does not enter the 1:1 transcript.
func (c *Conversation) SendGroup(payload string) error {
	if c == nil {
		return errors.New("conversation ended")
	}
	done := make(chan error, 1)
	select {
	case c.inbox <- cmdSendGroup{payload: payload, done: done}:
		select {
		case err := <-done:
			return err
		case <-c.ctx.Done():
			return c.ctx.Err()
		}
	case <-c.ctx.Done():
		return c.ctx.Err()
	}
}

// SetGroupSink routes inbound group payloads to sink.
// Ordinary 1:1 lines stay on the conversation event path.
func (c *Conversation) SetGroupSink(sink func(peer, payload string) error) {
	if c == nil {
		return
	}
	c.stateMu.Lock()
	c.groupSink = sink
	c.stateMu.Unlock()
}

// Quit ends this conversation and writes an end frame when the carrier is live.
func (c *Conversation) Quit() {
	select {
	case c.inbox <- cmdQuit{}:
	case <-c.ctx.Done():
	}
}

// Stop cancels the conversation loop.
func (c *Conversation) Stop() {
	if c == nil || c.cancel == nil {
		return
	}
	c.cancel()
}

// CloseLive closes the current carrier so the conversation enters the resume gap.
func (c *Conversation) CloseLive() {
	if c == nil {
		return
	}
	c.stateMu.Lock()
	live, ok := c.carrier.(carrierLive)
	c.stateMu.Unlock()
	if ok && live.conn != nil {
		_ = live.conn.Close()
	}
}

// DeliverResume attaches a resumed carrier.
func (c *Conversation) DeliverResume(conn transport.Transport, sess *session.Session) {
	select {
	case c.inbox <- cmdResume{conn: conn, sess: sess}:
	case <-c.ctx.Done():
		if conn != nil {
			_ = conn.Close()
		}
	}
}

// DropQueued clears lines waiting for resume so they are not written later.
func (c *Conversation) DropQueued() {
	if c == nil {
		return
	}
	done := make(chan struct{})
	select {
	case c.inbox <- cmdDropQueue{done: done}:
		select {
		case <-done:
		case <-c.ctx.Done():
		}
	case <-c.ctx.Done():
	}
}

// Lines returns the conversation transcript.
func (c *Conversation) Lines() []string {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return append([]string(nil), c.lines...)
}

func (c *Conversation) inResume() bool {
	resume, _ := c.statusBits()
	return resume
}

func (c *Conversation) statusBits() (resume bool, unread int) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	_, resume = c.carrier.(carrierResumeGap)
	return resume, c.unread
}

func (c *Conversation) resumeDeadline() time.Time {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if gap, ok := c.carrier.(carrierResumeGap); ok {
		return gap.until
	}
	return time.Time{}
}

func (c *Conversation) run() {
	defer c.finish()
	var resumeTimer *time.Timer
	stopTimer := func() {
		if resumeTimer == nil {
			return
		}
		resumeTimer.Stop()
		resumeTimer = nil
	}
	c.startRead()
	for {
		var timerC <-chan time.Time
		if resumeTimer != nil {
			timerC = resumeTimer.C
		}
		select {
		case <-c.ctx.Done():
			return
		case cmd := <-c.inbox:
			switch cmd := cmd.(type) {
			case cmdSend:
				if cmd.done != nil {
					cmd.done <- c.doSend(cmd.line)
				} else {
					_ = c.doSend(cmd.line)
				}
			case cmdDropQueue:
				c.doDropQueue()
				if cmd.done != nil {
					close(cmd.done)
				}
			case cmdSendGroup:
				if cmd.done != nil {
					cmd.done <- c.doSendGroup(cmd.payload)
				} else {
					_ = c.doSendGroup(cmd.payload)
				}
			case cmdQuit:
				c.doQuit()
				return
			case cmdResume:
				stopTimer()
				c.doResume(cmd.conn, cmd.sess)
				c.startRead()
			case cmdMigrate:
				stopTimer()
				if c.doMigrate(cmd.conn, cmd.sess) {
					c.startRead()
				}
			case cmdBreak:
				until, arm := c.doBreak(cmd.from, cmd.gen)
				if !arm {
					c.stateMu.Lock()
					done := c.ended
					c.stateMu.Unlock()
					if done {
						return
					}
					continue
				}
				stopTimer()
				if c.dialer {
					go c.retryDial()
					continue
				}
				d := time.Until(until)
				if d < 0 {
					d = 0
				}
				resumeTimer = time.NewTimer(d)
			case cmdDead:
				if c.doDead(cmd.gen) {
					return
				}
			case cmdExpire:
				if c.expireResume() {
					return
				}
			}
		case <-timerC:
			resumeTimer = nil
			if c.expireResume() {
				return
			}
		}
	}
}

func (c *Conversation) startRead() {
	c.stateMu.Lock()
	live, ok := c.carrier.(carrierLive)
	gen := c.gen
	c.stateMu.Unlock()
	if !ok || live.conn == nil {
		return
	}
	go c.readLoop(live.conn, gen)
}

func (c *Conversation) readLoop(conn transport.Transport, gen uint64) {
	for {
		data, err := conn.Read(c.ctx)
		if err != nil {
			c.stateMu.Lock()
			stop := c.quitting || c.ended
			c.stateMu.Unlock()
			if stop {
				return
			}
			select {
			case c.inbox <- cmdBreak{from: conn, gen: gen}:
			case <-c.ctx.Done():
			}
			return
		}
		c.stateMu.Lock()
		sess := c.sess
		stop := c.quitting || c.ended
		c.stateMu.Unlock()
		if stop {
			return
		}
		text, display, openErr := session.Open(sess, data)
		if openErr != nil {
			if !session.Finished(sess) {
				continue
			}
			c.tellFinished(conn, sess)
			select {
			case c.inbox <- cmdDead{gen: gen}:
			case <-c.ctx.Done():
			}
			return
		}
		if session.Finished(sess) {
			select {
			case c.inbox <- cmdDead{gen: gen}:
			case <-c.ctx.Done():
			}
			return
		}
		if display {
			if c.deliverGroup(text) {
				continue
			}
			c.stateMu.Lock()
			c.lines = append(c.lines, "peer: "+text)
			c.stateMu.Unlock()
			c.emit(EvPeerLine, text)
		}
	}
}

func (c *Conversation) deliverGroup(text string) bool {
	if !isGroupPayload(text) {
		return false
	}
	c.stateMu.Lock()
	sink := c.groupSink
	peer := c.peer
	c.stateMu.Unlock()
	if sink == nil {
		return false
	}
	_ = sink(peer, text)
	return true
}

func (c *Conversation) doSendGroup(payload string) error {
	c.stateMu.Lock()
	live, ok := c.carrier.(carrierLive)
	sess := c.sess
	c.stateMu.Unlock()
	if !ok || sess == nil || live.conn == nil {
		return errors.New("send failed")
	}
	frame, err := session.Seal(sess, payload, session.Highest(sess))
	if err != nil {
		return err
	}
	return live.conn.Write(c.ctx, frame)
}

func (c *Conversation) doDropQueue() {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	gap, ok := c.carrier.(carrierResumeGap)
	if !ok {
		return
	}
	gap.queue = nil
	c.carrier = gap
}

func (c *Conversation) doSend(line string) error {
	c.stateMu.Lock()
	switch s := c.carrier.(type) {
	case carrierLive:
		conn, sess := s.conn, c.sess
		c.stateMu.Unlock()
		if sess == nil || conn == nil {
			return errors.New("send failed")
		}
		frame, err := session.Seal(sess, line, session.Highest(sess))
		if err != nil {
			return err
		}
		if err := conn.Write(c.ctx, frame); err != nil {
			return err
		}
		c.stateMu.Lock()
		c.lines = append(c.lines, "you: "+line)
		c.stateMu.Unlock()
		c.emit(EvSelfLine, line)
		return nil
	case carrierResumeGap:
		s.queue = append(s.queue, line)
		c.carrier = s
		c.lines = append(c.lines, "you: "+line)
		c.stateMu.Unlock()
		return nil
	default:
		c.stateMu.Unlock()
		return errors.New("conversation ended")
	}
}

func (c *Conversation) doQuit() {
	c.stateMu.Lock()
	if c.quitting || c.ended {
		c.stateMu.Unlock()
		return
	}
	c.quitting = true
	c.ended = true
	sess := c.sess
	var conn transport.Transport
	if live, ok := c.carrier.(carrierLive); ok {
		conn = live.conn
	}
	c.carrier = carrierGone{}
	c.stateMu.Unlock()
	if sess != nil && conn != nil {
		if frame, err := session.End(sess); err == nil {
			_ = conn.Write(c.ctx, frame)
		}
		_ = conn.Close()
	}
	c.emit(EvEnded, "quit")
}

func (c *Conversation) doMigrate(conn transport.Transport, sess *session.Session) bool {
	c.stateMu.Lock()
	if !c.bootstrap || c.ended || c.quitting || conn == nil || sess == nil {
		c.stateMu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		return false
	}
	var old transport.Transport
	if live, ok := c.carrier.(carrierLive); ok {
		old = live.conn
	}
	c.sess = sess
	c.gen++
	c.bootstrap = false
	c.carrier = carrierLive{conn: conn}
	c.stateMu.Unlock()
	if old != nil && old != conn {
		_ = old.Close()
	}
	return true
}

func (c *Conversation) doResume(conn transport.Transport, sess *session.Session) {
	c.stateMu.Lock()
	var queue []string
	if gap, ok := c.carrier.(carrierResumeGap); ok {
		queue = gap.queue
		gap.queue = nil
		c.carrier = gap
	} else if live, ok := c.carrier.(carrierLive); ok && live.conn != nil && live.conn != conn {
		old := live.conn
		c.stateMu.Unlock()
		_ = old.Close()
		c.stateMu.Lock()
	}
	if sess != nil {
		c.sess = sess
	}
	c.gen++
	c.carrier = carrierLive{conn: conn}
	useSess := c.sess
	c.stateMu.Unlock()
	for _, line := range queue {
		if useSess == nil || conn == nil {
			break
		}
		frame, err := session.Seal(useSess, line, session.Highest(useSess))
		if err != nil {
			break
		}
		if err := conn.Write(c.ctx, frame); err != nil {
			break
		}
	}
	c.emit(EvResumed, "")
}

func (c *Conversation) doBreak(from transport.Transport, gen uint64) (time.Time, bool) {
	c.stateMu.Lock()
	if c.quitting || c.ended || gen != c.gen {
		c.stateMu.Unlock()
		return time.Time{}, false
	}
	if session.Finished(c.sess) {
		c.ended = true
		c.carrier = carrierGone{}
		c.stateMu.Unlock()
		c.emit(EvEnded, "")
		return time.Time{}, false
	}
	if live, ok := c.carrier.(carrierLive); ok && live.conn != nil && live.conn != from {
		c.stateMu.Unlock()
		return time.Time{}, false
	}
	until := time.Now().Add(c.window)
	c.carrier = carrierResumeGap{until: until}
	c.stateMu.Unlock()
	c.emit(EvBroke, "")
	return until, true
}

func (c *Conversation) doDead(gen uint64) bool {
	c.stateMu.Lock()
	if gen != c.gen || c.ended {
		c.stateMu.Unlock()
		return c.ended
	}
	c.ended = true
	c.carrier = carrierGone{}
	c.stateMu.Unlock()
	c.emit(EvEnded, "")
	return true
}

func (c *Conversation) expireResume() bool {
	c.stateMu.Lock()
	if c.quitting || c.ended {
		c.stateMu.Unlock()
		return false
	}
	if _, ok := c.carrier.(carrierLive); ok {
		c.stateMu.Unlock()
		return false
	}
	c.ended = true
	c.carrier = carrierGone{}
	c.stateMu.Unlock()
	c.emit(EvEnded, "")
	return true
}

func (c *Conversation) retryDial() {
	for {
		c.stateMu.Lock()
		until := time.Time{}
		if gap, ok := c.carrier.(carrierResumeGap); ok {
			until = gap.until
		}
		sess := c.sess
		addr := c.addr
		stop := c.quitting || c.ended
		c.stateMu.Unlock()
		if stop || sess == nil || addr == "" || c.direct == nil {
			return
		}
		if !time.Now().Before(until) {
			select {
			case c.inbox <- cmdExpire{}:
			case <-c.ctx.Done():
			}
			return
		}
		time.Sleep(time.Second)
		c.stateMu.Lock()
		var lines []string
		if gap, ok := c.carrier.(carrierResumeGap); ok {
			until = gap.until
			lines = append([]string(nil), gap.queue...)
		} else {
			c.stateMu.Unlock()
			return
		}
		sess = c.sess
		stop = c.quitting || c.ended
		c.stateMu.Unlock()
		if stop || sess == nil {
			return
		}
		if !time.Now().Before(until) {
			select {
			case c.inbox <- cmdExpire{}:
			case <-c.ctx.Done():
			}
			return
		}
		conn, err := c.direct.Dial(c.ctx, addr)
		if err != nil {
			continue
		}
		err = PushResume(c.ctx, conn, sess, time.Now(), until, lines)
		if err != nil {
			_ = conn.Close()
			continue
		}
		c.stateMu.Lock()
		if gap, ok := c.carrier.(carrierResumeGap); ok {
			if len(gap.queue) >= len(lines) {
				gap.queue = append([]string(nil), gap.queue[len(lines):]...)
			} else {
				gap.queue = nil
			}
			c.carrier = gap
		}
		c.stateMu.Unlock()
		select {
		case c.inbox <- cmdResume{conn: conn, sess: sess}:
		case <-c.ctx.Done():
			_ = conn.Close()
		}
		return
	}
}

func (c *Conversation) tellFinished(conn transport.Transport, sess *session.Session) {
	if frame := session.FailureNotice(sess); len(frame) > 0 && conn != nil {
		_ = conn.Write(c.ctx, frame)
	}
	if conn != nil {
		_ = conn.Close()
	}
}

func (c *Conversation) emit(kind EvKind, text string) {
	if c.reg == nil {
		return
	}
	if kind == EvPeerLine {
		c.reg.noteUnread(c.id)
	}
	ev := ConvEvent{ID: c.id, Peer: c.peer, Kind: kind, Text: text}
	select {
	case c.reg.events <- ev:
	case <-c.ctx.Done():
	}
}

func (c *Conversation) finish() {
	c.cancel()
	c.stateMu.Lock()
	if live, ok := c.carrier.(carrierLive); ok && live.conn != nil {
		_ = live.conn.Close()
		c.carrier = carrierGone{}
	}
	c.stateMu.Unlock()
	if c.reg != nil {
		c.reg.remove(c.id)
	}
}

type convCmd interface{ convCmd() }

type cmdSend struct {
	line string
	done chan error
}

func (cmdSend) convCmd() {}

type cmdDropQueue struct {
	done chan struct{}
}

func (cmdDropQueue) convCmd() {}

type cmdSendGroup struct {
	payload string
	done    chan error
}

func (cmdSendGroup) convCmd() {}

type cmdQuit struct{}

func (cmdQuit) convCmd() {}

type cmdResume struct {
	conn transport.Transport
	sess *session.Session
}

func (cmdResume) convCmd() {}

type cmdMigrate struct {
	conn transport.Transport
	sess *session.Session
}

func (cmdMigrate) convCmd() {}

type cmdBreak struct {
	from transport.Transport
	gen  uint64
}

func (cmdBreak) convCmd() {}

type cmdDead struct {
	gen uint64
}

func (cmdDead) convCmd() {}

type cmdExpire struct{}

func (cmdExpire) convCmd() {}

// EvKind is a conversation event kind.
type EvKind uint8

const (
	// EvPeerLine is a displayed peer line.
	EvPeerLine EvKind = iota
	// EvSelfLine is a local line that was sent or queued.
	EvSelfLine
	// EvBroke is a carrier drop that armed resume.
	EvBroke
	// EvEnded is a finished conversation.
	EvEnded
	// EvResumed is a successful resume.
	EvResumed
)

// ConvEvent is one conversation event.
type ConvEvent struct {
	// ID is the conversation id.
	ID ConvID
	// Peer is the other identity public key.
	Peer string
	// Kind is the event kind.
	Kind EvKind
	// Text is the line or end reason.
	Text string
}
