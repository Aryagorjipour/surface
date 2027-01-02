package conv

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
)

const (
	// PhraseRelayStopped is shown when a relay attempt ends without a direct handshake.
	PhraseRelayStopped = "direct connection was not established in time; the temporary relay has stopped"
	// PhraseNoRelay is shown when a direct attempt ends without a handshake.
	PhraseNoRelay = "direct connection was not established"
)

// Attempt starts a connect attempt and returns after the attempt has started.
func (n *Node) Attempt(dialer bool, addr, id, caller, target string, proof session.HandshakeKey) error {
	if n == nil {
		return errors.New("refused")
	}
	n.mu.Lock()
	budget := n.cfg.AttemptBudget
	poll := n.cfg.AcceptPoll
	n.mu.Unlock()
	if dialer && poll < budget {
		budget -= poll
	}
	parent := n.Parent()
	ctx, cancel := context.WithDeadline(parent, time.Now().Add(budget))
	started := make(chan struct{})
	go func() {
		defer cancel()
		defer n.postDone(id)
		n.runAttempt(ctx, dialer, addr, id, caller, target, proof, started)
	}()
	select {
	case <-started:
		return nil
	case <-ctx.Done():
		return nil
	case <-parent.Done():
		return nil
	}
}

func (n *Node) runAttempt(ctx context.Context, dialer bool, addr, id, caller, target string, proof session.HandshakeKey, started chan struct{}) {
	var once sync.Once
	release := func() { once.Do(func() { close(started) }) }
	defer release()
	if dialer {
		if n.dialDirect(ctx, addr, id, caller, target, proof) {
			return
		}
	} else if n.waitDirect(ctx, n.DialTimeout(), id) {
		return
	}
	if ctx.Err() != nil {
		_ = n.failAttempt(ctx, id)
		return
	}
	done := make(chan struct{})
	go func() {
		n.fallbacks(ctx, id, caller, target, proof, dialer)
		close(done)
	}()
	var nextDial time.Time
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if n.directReady(id) {
			return
		}
		if n.onBootstrap(id) {
			release()
		}
		select {
		case <-ctx.Done():
			_ = n.failAttempt(ctx, id)
			return
		case <-done:
			done = nil
			if n.directReady(id) {
				return
			}
			if !n.onBootstrap(id) && strings.TrimSpace(n.relayAddr()) == "" {
				_ = n.failAttempt(ctx, id)
				return
			}
		case <-tick.C:
			if dialer && n.onBootstrap(id) && !time.Now().Before(nextDial) {
				nextDial = time.Now().Add(50 * time.Millisecond)
				if n.dialDirect(ctx, n.directAddr(target, addr), id, caller, target, proof) {
					return
				}
			}
		}
	}
}

func (n *Node) fallbacks(ctx context.Context, id, caller, target string, proof session.HandshakeKey, dialer bool) {
	if n.iceDialer() != nil {
		n.icePath(ctx, id, caller, target, proof, dialer)
		return
	}
	if n.punchDialer() != nil {
		n.punchPath(ctx, id, caller, target, proof, dialer)
	}
	if n.chatting(id) || ctx.Err() != nil {
		return
	}
	if n.relayDialer() != nil {
		n.relayPath(ctx, id, caller, target, proof, dialer)
	}
}

func (n *Node) failAttempt(ctx context.Context, id string) error {
	if ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		if n.registry != nil {
			_ = n.registry.DropBootstrap(ConvID(id))
		}
		return nil
	}
	dropped := false
	if n.registry != nil {
		dropped = n.registry.DropBootstrap(ConvID(id))
	}
	if n.directReady(id) {
		return nil
	}
	phrase := PhraseNoRelay
	if dropped || strings.TrimSpace(n.relayAddr()) != "" {
		phrase = PhraseRelayStopped
	}
	n.say(phrase)
	if n.cfg.OnAttemptEnd != nil {
		n.cfg.OnAttemptEnd()
	}
	return nil
}

func (n *Node) directReady(id string) bool {
	if n.registry == nil || !n.registry.Has(ConvID(id)) {
		return false
	}
	return !n.registry.Bootstrap(ConvID(id))
}

func (n *Node) onBootstrap(id string) bool {
	return n.registry != nil && n.registry.Bootstrap(ConvID(id))
}

func (n *Node) directAddr(target, fallback string) string {
	if n.cfg.LookupAddr != nil {
		if addr := strings.TrimSpace(n.cfg.LookupAddr(target)); addr != "" {
			return addr
		}
		return fallback
	}
	if strings.TrimSpace(target) == "" {
		return fallback
	}
	n.mu.Lock()
	conn := n.cfg.Connector
	n.mu.Unlock()
	if conn == nil {
		return fallback
	}
	peer, err := conn.Lookup(n.Parent(), target)
	if err != nil || peer == nil || strings.TrimSpace(peer.Address) == "" {
		return fallback
	}
	return peer.Address
}

func (n *Node) waitDirect(ctx context.Context, d time.Duration, id string) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if n.directReady(id) {
			return true
		}
		select {
		case <-ctx.Done():
			return n.directReady(id)
		case <-timer.C:
			return n.directReady(id)
		case <-tick.C:
		}
	}
}

func (n *Node) chatting(id string) bool {
	if n.registry == nil {
		return false
	}
	return n.registry.Has(ConvID(id))
}

func (n *Node) dialDirect(ctx context.Context, raw, id, caller, target string, proof session.HandshakeKey) bool {
	if _, _, err := net.SplitHostPort(raw); err != nil {
		return false
	}
	direct := n.directDialer()
	if direct == nil {
		return false
	}
	dialCtx, cancel := context.WithTimeout(ctx, n.DialTimeout())
	c, err := direct.Dial(dialCtx, raw)
	cancel()
	if err != nil {
		return false
	}
	callerID, targetID := n.handshakeIDs(id)
	sess, err := n.gate.DialAdmitted(ctx, c, id, caller, target, callerID, targetID, proof)
	if err != nil {
		_ = c.Close()
		if errors.Is(err, session.ErrNeedV2Fallback) {
			return n.dialDirectV2(ctx, raw, id, caller, target, callerID, targetID, proof)
		}
		if hardLiveError(err) {
			n.say(err.Error())
			return true
		}
		return false
	}
	n.noteLiveSession(sess, targetID)
	return n.finishDirectDial(c, sess, id, target, raw)
}

func (n *Node) dialDirectV2(ctx context.Context, raw, id, caller, target, callerID, targetID string, proof session.HandshakeKey) bool {
	if refuse := n.livePolicy().refuseClassical(targetID); refuse != nil {
		n.say(refuse.Error())
		return true
	}
	direct := n.directDialer()
	if direct == nil {
		return false
	}
	dialCtx, cancel := context.WithTimeout(ctx, n.DialTimeout())
	c, err := direct.Dial(dialCtx, raw)
	cancel()
	if err != nil {
		return false
	}
	sess, err := n.gate.DialAdmittedV2(ctx, c, id, caller, target, callerID, targetID, proof)
	if err != nil {
		_ = c.Close()
		if hardLiveError(err) {
			n.say(err.Error())
			return true
		}
		return false
	}
	n.noteLiveSession(sess, targetID)
	return n.finishDirectDial(c, sess, id, target, raw)
}

func (n *Node) finishDirectDial(c transport.Transport, sess *session.Session, id, target, raw string) bool {
	if n.onBootstrap(id) {
		if err := n.registry.Migrate(ConvID(id), c, sess); err != nil {
			_ = c.Close()
			return false
		}
		n.say(ConnectedPrompt(true))
		return true
	}
	n.say(ConnectedPrompt(true))
	if !n.beginChat(c, sess, true, raw, ConvID(id), target, false, time.Time{}) {
		_ = c.Close()
	}
	return true
}

func (n *Node) postDone(id string) {
	if id == "" {
		return
	}
	n.mu.Lock()
	conn := n.cfg.Connector
	n.mu.Unlock()
	if conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = conn.PunchDone(ctx, id)
}

func (n *Node) postTicket(ctx context.Context, id, ticket string) string {
	n.mu.Lock()
	conn := n.cfg.Connector
	n.mu.Unlock()
	if conn == nil {
		return ""
	}
	peer, err := conn.PunchTicket(ctx, id, ticket)
	if err != nil {
		return ""
	}
	return peer
}

func (n *Node) icePath(ctx context.Context, id, caller, target string, proof session.HandshakeKey, dialer bool) {
	if n.chatting(id) {
		return
	}
	ice := n.iceDialer()
	if ice == nil {
		return
	}
	link, err := ice.Establish(ctx, ICEConnect{RequestID: id, Controlling: dialer, Key: proof})
	if err != nil || link == nil {
		return
	}
	owned := true
	defer func() {
		if owned {
			_ = link.Close()
		}
	}()
	if dialer {
		callerID, targetID := n.handshakeIDs(id)
		sess, err := n.streamHandshake(ctx, link, id, caller, target, callerID, targetID, proof, true)
		if err != nil {
			if errors.Is(err, session.ErrNeedV2Fallback) {
				_ = link.Close()
				owned = false
				n.icePathV2(ctx, id, caller, target, proof)
				return
			}
			if hardLiveError(err) {
				n.say(err.Error())
			}
			return
		}
		if n.beginChat(link, sess, true, "", ConvID(id), target, false, time.Time{}) {
			owned = false
			n.say(ConnectedPrompt(true))
		}
		return
	}
	msg, err := link.Read(ctx)
	if err != nil {
		return
	}
	reply, sess, err := n.acceptDirect(msg, id, caller, target, proof)
	if err != nil {
		return
	}
	if err := link.Write(ctx, reply); err != nil {
		return
	}
	if n.beginChat(link, sess, false, "", ConvID(id), caller, false, time.Time{}) {
		owned = false
		n.say("\n" + ConnectedPrompt(false))
	}
}

func (n *Node) punchPath(ctx context.Context, id, caller, target string, proof session.HandshakeKey, dialer bool) {
	if n.chatting(id) {
		return
	}
	punch := n.punchDialer()
	if punch == nil {
		return
	}
	link, peer, err := punch.Establish(ctx, func(ctx context.Context, ticket string) string {
		if n.chatting(id) {
			return ""
		}
		return n.postTicket(ctx, id, ticket)
	})
	if err != nil || link == nil {
		return
	}
	keep := false
	defer func() {
		if !keep {
			_ = link.Close()
		}
	}()
	handCtx, stop := n.datagramCtx(ctx)
	defer stop()
	if dialer {
		keep = n.udpDial(handCtx, link, peer, id, caller, target, proof)
		return
	}
	keep = n.udpAccept(handCtx, link, peer, id, caller, target, proof)
}

func (n *Node) datagramCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	noop := func() {}
	if strings.TrimSpace(n.relayAddr()) == "" {
		return ctx, noop
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return ctx, noop
	}
	left := time.Until(deadline)
	if left <= 0 {
		return ctx, noop
	}
	return context.WithTimeout(ctx, left/2)
}

func (n *Node) udpDial(ctx context.Context, link transport.Transport, peer, id, caller, target string, proof session.HandshakeKey) bool {
	v3ctx := ctx
	if deadline, ok := ctx.Deadline(); ok {
		left := time.Until(deadline)
		if left > 2*n.cfg.PunchEvery {
			var cancel context.CancelFunc
			v3ctx, cancel = context.WithTimeout(ctx, left/2)
			defer cancel()
		}
	}
	ok, hard := n.udpDialWire(v3ctx, link, peer, id, caller, target, proof, true)
	if ok {
		return true
	}
	if hard {
		return true
	}
	if n.chatting(id) {
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	ok, _ = n.udpDialWire(ctx, link, peer, id, caller, target, proof, false)
	return ok
}

func (n *Node) udpDialWire(ctx context.Context, link transport.Transport, peer, id, caller, target string, proof session.HandshakeKey, hybrid bool) (bool, bool) {
	callerID, targetID := n.handshakeIDs(id)
	var (
		msg []byte
		st  *session.Handshake
		err error
	)
	if hybrid {
		msg, st, err = session.Offer(id, caller, target, callerID, targetID, proof)
	} else {
		if refuse := n.livePolicy().refuseClassical(targetID); refuse != nil {
			n.say(refuse.Error())
			return false, true
		}
		msg, st, err = session.OfferV2(id, caller, target, callerID, targetID, proof)
	}
	if err != nil {
		return false, false
	}
	tick := time.NewTicker(n.cfg.PunchEvery)
	defer tick.Stop()
	sawReply := false
	sawFailedV3 := false
	for {
		if n.chatting(id) || ctx.Err() != nil {
			if hybrid && ctx.Err() != nil && sawFailedV3 {
				n.say(session.V3HandshakeWarning)
				return false, true
			}
			if hybrid && !sawReply && ctx.Err() != nil {
				return false, false
			}
			return n.chatting(id), false
		}
		if err := link.Write(ctx, msg); err != nil {
			return false, false
		}
		readCtx, cancel := context.WithTimeout(ctx, n.cfg.PunchEvery)
		reply, err := link.Read(readCtx)
		cancel()
		if err != nil {
			select {
			case <-ctx.Done():
				if hybrid && sawFailedV3 {
					n.say(session.V3HandshakeWarning)
					return false, true
				}
				return false, false
			case <-tick.C:
				continue
			}
		}
		sawReply = true
		sess, err := session.FinishOffer(reply, st)
		if err != nil {
			if hybrid {
				if v3ShapedReply(reply) {
					sawFailedV3 = true
				}
				continue
			}
			continue
		}
		n.noteLiveSession(sess, targetID)
		if n.beginChat(link, sess, true, peer, ConvID(id), target, false, time.Time{}) {
			n.say(ConnectedPrompt(true))
			return true, false
		}
		return false, false
	}
}

func (n *Node) udpAccept(ctx context.Context, link transport.Transport, peer, id, caller, target string, proof session.HandshakeKey) bool {
	var cache offerCache
	for {
		if n.chatting(id) || ctx.Err() != nil {
			return false
		}
		msg, err := link.Read(ctx)
		if err != nil {
			return false
		}
		reply, sess, reused, refused := n.takeUDPOffer(&cache, msg, id, caller, target, proof)
		if refused || reply == nil {
			continue
		}
		if err := link.Write(ctx, reply); err != nil {
			return false
		}
		if reused || sess == nil {
			continue
		}
		if n.beginChat(link, sess, false, peer, ConvID(id), caller, false, time.Time{}) {
			n.say("\n" + ConnectedPrompt(false))
			return true
		}
		return false
	}
}

func (n *Node) takeUDPOffer(cache *offerCache, msg []byte, id, caller, target string, proof session.HandshakeKey) (reply []byte, sess *session.Session, reused bool, refused bool) {
	var opened *session.Session
	out, reused, refused := cache.decide(msg, func(in []byte) ([]byte, error) {
		reply, next, err := n.acceptDirect(in, id, caller, target, proof)
		opened = next
		return reply, err
	})
	return out, opened, reused, refused
}

func (n *Node) acceptDirect(msg []byte, id, caller, target string, proof session.HandshakeKey) ([]byte, *session.Session, error) {
	callerID, targetID := n.handshakeIDs(id)
	if offerWire(msg) == session.WireVersion {
		if err := n.livePolicy().refuseClassical(callerID); err != nil {
			n.say(err.Error())
			return nil, nil, err
		}
	}
	reply, sess, err := session.AcceptOffer(msg, id, caller, target, callerID, targetID, proof, n.gate.AlreadyAdmitted(id))
	if err != nil {
		return nil, nil, err
	}
	if err := n.gate.Admit(id, sess); err != nil {
		return nil, nil, err
	}
	n.noteLiveSession(sess, callerID)
	return reply, sess, nil
}

func (n *Node) relayPath(ctx context.Context, id, caller, target string, proof session.HandshakeKey, dialer bool) {
	if n.chatting(id) {
		return
	}
	relay := n.relayDialer()
	if relay == nil {
		return
	}
	n.mu.Lock()
	identity := n.cfg.Identity
	n.mu.Unlock()
	peerKey := target
	if !dialer {
		peerKey = caller
	}
	token, err := DeriveRelayToken(identity, peerKey, id, caller, target)
	if err != nil {
		return
	}
	link, err := relay.Dial(ctx, token)
	if err != nil {
		return
	}
	owned := true
	defer func() {
		if owned {
			_ = link.Close()
		}
	}()
	if dialer {
		callerID, targetID := n.handshakeIDs(id)
		sess, err := n.streamHandshake(ctx, link, id, caller, target, callerID, targetID, proof, true)
		if err != nil {
			if errors.Is(err, session.ErrNeedV2Fallback) {
				_ = link.Close()
				owned = false
				n.relayPathV2(ctx, id, caller, target, proof)
				return
			}
			if hardLiveError(err) {
				n.say(err.Error())
			}
			return
		}
		if n.beginChat(link, sess, true, "", ConvID(id), target, true, deadlineOf(ctx)) {
			owned = false
			n.say(ConnectedPrompt(true))
		}
		return
	}
	msg, err := link.Read(ctx)
	if err != nil {
		return
	}
	reply, sess, err := n.acceptDirect(msg, id, caller, target, proof)
	if err != nil {
		return
	}
	if err := link.Write(ctx, reply); err != nil {
		return
	}
	if n.beginChat(link, sess, false, "", ConvID(id), caller, true, deadlineOf(ctx)) {
		owned = false
		n.say("\n" + ConnectedPrompt(false))
	}
}

func deadlineOf(ctx context.Context) time.Time {
	if ctx == nil {
		return time.Time{}
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return time.Time{}
	}
	return deadline
}

// ConnectedPrompt is the line printed when a conversation starts.
func ConnectedPrompt(dialer bool) string {
	if dialer {
		return "connected — type messages (/quit to leave)"
	}
	return ">>> peer connected — type messages (/quit to leave)"
}

func (n *Node) handshakeIDs(id string) (string, string) {
	if n.cfg.HandshakeIDs != nil {
		return n.cfg.HandshakeIDs(id)
	}
	return "", ""
}

func (n *Node) beginChat(conn transport.Transport, sess *session.Session, dialer bool, addr string, id ConvID, peer string, bootstrap bool, until time.Time) bool {
	if n.cfg.BeginChat != nil {
		return n.cfg.BeginChat(conn, sess, dialer, addr, id, peer, bootstrap, until)
	}
	if n.registry == nil {
		return false
	}
	_, err := n.registry.Attach(AttachReq{
		ID:     id,
		Peer:   peer,
		Sess:   sess,
		Conn:   conn,
		Dialer: dialer,
		Addr:   addr,
	})
	if err != nil {
		return false
	}
	if bootstrap {
		n.registry.MarkBootstrap(id, until)
	}
	return true
}

func (n *Node) say(text string) {
	if n.cfg.Say != nil {
		n.cfg.Say(text)
	}
}

func (n *Node) directDialer() DirectDialer {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.direct
}

func (n *Node) punchDialer() PunchDialer {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.punch
}

func (n *Node) iceDialer() ICEDialer {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ice
}

func (n *Node) relayDialer() RelayDialer {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.relay
}

func (n *Node) relayAddr() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cfg.RelayAddr
}
