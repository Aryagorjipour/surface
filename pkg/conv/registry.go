package conv

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
)

// ConvID is a conversation identifier, typically the connect request id.
type ConvID string

type convFocus struct {
	id  ConvID
	set bool
}

var (
	// ErrAtCapacity is returned when Attach would exceed the conversation ceiling.
	ErrAtCapacity = errors.New("max concurrent chats reached")
	// ErrAlreadyAttached is returned when Attach is called for a live id.
	ErrAlreadyAttached = errors.New("conversation already attached")
	// ErrUnknownConv is returned when the conversation id is not live.
	ErrUnknownConv = errors.New("unknown conversation")
)

// Registry keeps live conversations and the focused conversation.
type Registry struct {
	mu     sync.Mutex
	byID   map[ConvID]*Conversation
	focus  convFocus
	max    int
	events chan ConvEvent
	parent context.Context
	window time.Duration
	direct DirectDialer
}

// NewRegistry returns a Registry. maxChats below 1 becomes 4.
// resumeWindow at or below 0 becomes 60s.
func NewRegistry(parent context.Context, maxChats int, resumeWindow time.Duration) *Registry {
	return NewRegistryDialer(parent, maxChats, resumeWindow, nil)
}

// NewRegistryDialer returns a Registry that resumes through direct.
func NewRegistryDialer(parent context.Context, maxChats int, resumeWindow time.Duration, direct DirectDialer) *Registry {
	if parent == nil {
		parent = context.Background()
	}
	if maxChats < 1 {
		maxChats = DefaultMaxChats
	}
	if resumeWindow <= 0 {
		resumeWindow = DefaultResumeWindow
	}
	return &Registry{
		byID:   make(map[ConvID]*Conversation),
		max:    maxChats,
		events: make(chan ConvEvent, 256),
		parent: parent,
		window: resumeWindow,
		direct: direct,
	}
}

// Attach starts a conversation for req.
func (r *Registry) Attach(req AttachReq) (*Conversation, error) {
	if req.ID == "" || req.Sess == nil || req.Conn == nil {
		return nil, errors.New("invalid attach")
	}
	r.mu.Lock()
	if _, ok := r.byID[req.ID]; ok {
		r.mu.Unlock()
		return nil, ErrAlreadyAttached
	}
	if len(r.byID) >= r.max {
		r.mu.Unlock()
		return nil, ErrAtCapacity
	}
	ctx, cancel := context.WithCancel(r.parent)
	c := &Conversation{
		id:      req.ID,
		peer:    req.Peer,
		inbox:   make(chan convCmd, 32),
		ctx:     ctx,
		cancel:  cancel,
		sess:    req.Sess,
		carrier: carrierLive{conn: req.Conn},
		dialer:  req.Dialer,
		addr:    req.Addr,
		window:  r.window,
		direct:  r.direct,
		gen:     1,
		reg:     r,
	}
	r.byID[req.ID] = c
	r.focus = convFocus{id: req.ID, set: true}
	r.mu.Unlock()
	go c.run()
	return c, nil
}

// SetMax replaces the conversation ceiling. Open chats stay open.
func (r *Registry) SetMax(n int) {
	if r == nil || n < 1 {
		return
	}
	r.mu.Lock()
	r.max = n
	r.mu.Unlock()
}

// Max returns the conversation ceiling.
func (r *Registry) Max() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.max
}

// MarkBootstrap marks id as a relay bootstrap conversation until until.
func (r *Registry) MarkBootstrap(id ConvID, until time.Time) {
	if r == nil {
		return
	}
	r.mu.Lock()
	c := r.byID[id]
	r.mu.Unlock()
	if c == nil {
		return
	}
	c.stateMu.Lock()
	c.bootstrap = true
	c.budget = until
	c.stateMu.Unlock()
}

// Bootstrap reports whether id is still a relay bootstrap conversation.
func (r *Registry) Bootstrap(id ConvID) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	c := r.byID[id]
	r.mu.Unlock()
	if c == nil {
		return false
	}
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.bootstrap
}

// BootstrapOpen reports whether a bootstrap re-admit is still inside the budget.
func (r *Registry) BootstrapOpen(id ConvID) bool {
	if r == nil || !r.Bootstrap(id) {
		return false
	}
	r.mu.Lock()
	c := r.byID[id]
	r.mu.Unlock()
	if c == nil {
		return false
	}
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.budget.IsZero() || time.Now().Before(c.budget)
}

// Migrate replaces a bootstrap carrier with a direct carrier.
func (r *Registry) Migrate(id ConvID, conn transport.Transport, sess *session.Session) error {
	if r == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return ErrUnknownConv
	}
	r.mu.Lock()
	c := r.byID[id]
	r.mu.Unlock()
	if c == nil || conn == nil || sess == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return ErrUnknownConv
	}
	select {
	case c.inbox <- cmdMigrate{conn: conn, sess: sess}:
		return nil
	case <-c.ctx.Done():
		_ = conn.Close()
		return c.ctx.Err()
	}
}

// DropBootstrap cancels a bootstrap conversation and reports whether it was dropped.
func (r *Registry) DropBootstrap(id ConvID) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	c := r.byID[id]
	r.mu.Unlock()
	if c == nil {
		return false
	}
	c.stateMu.Lock()
	boot := c.bootstrap
	c.stateMu.Unlock()
	if !boot {
		return false
	}
	c.cancel()
	return true
}

// Focus selects id and clears its unread count.
func (r *Registry) Focus(id ConvID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.byID[id]
	if !ok {
		return ErrUnknownConv
	}
	r.focus = convFocus{id: id, set: true}
	c.stateMu.Lock()
	c.unread = 0
	c.stateMu.Unlock()
	return nil
}

// FocusRef selects a conversation by id, peer key, or unique prefix.
func (r *Registry) FocusRef(ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ErrUnknownConv
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.byID[ConvID(ref)]; ok {
		r.focus = convFocus{id: c.id, set: true}
		c.stateMu.Lock()
		c.unread = 0
		c.stateMu.Unlock()
		return nil
	}
	var matches []*Conversation
	for _, c := range r.byID {
		if c.peer == ref || strings.HasPrefix(c.peer, ref) || strings.HasPrefix(string(c.id), ref) {
			matches = append(matches, c)
		}
	}
	if len(matches) != 1 {
		return ErrUnknownConv
	}
	r.focus = convFocus{id: matches[0].id, set: true}
	matches[0].stateMu.Lock()
	matches[0].unread = 0
	matches[0].stateMu.Unlock()
	return nil
}

// Focused returns the focused conversation.
func (r *Registry) Focused() (*Conversation, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.focus.set {
		return nil, false
	}
	c, ok := r.byID[r.focus.id]
	return c, ok && c != nil
}

// AtCapacity reports whether the conversation ceiling is reached.
func (r *Registry) AtCapacity() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byID) >= r.max
}

// Has reports whether id is live.
func (r *Registry) Has(id ConvID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.byID[id]
	return ok
}

// Len returns the number of live conversations.
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byID)
}

// Owns is true while any conversation for peer exists, including a resume gap.
func (r *Registry) Owns(peer string) bool {
	if r == nil || peer == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.byID {
		if c != nil && c.peer == peer {
			return true
		}
	}
	return false
}

// ForPeer returns one conversation owned by peer.
func (r *Registry) ForPeer(peer string) *Conversation {
	if r == nil || peer == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.byID {
		if c != nil && c.peer == peer {
			return c
		}
	}
	return nil
}

// PeerOf returns the peer key for id.
func (r *Registry) PeerOf(id ConvID) string {
	if r == nil || id == "" {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.byID[id]
	if c == nil {
		return ""
	}
	return c.peer
}

// IDForPeer returns the conversation id when exactly one conversation owns peer.
func (r *Registry) IDForPeer(peer string) ConvID {
	r.mu.Lock()
	defer r.mu.Unlock()
	var found ConvID
	n := 0
	for id, c := range r.byID {
		if c.peer == peer {
			found = id
			n++
		}
	}
	if n == 1 {
		return found
	}
	return ""
}

// ExpectingResume reports whether any conversation is waiting to resume.
func (r *Registry) ExpectingResume() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.byID {
		if c.inResume() {
			return true
		}
	}
	return false
}

// ResumeUntil returns the resume deadline for id.
func (r *Registry) ResumeUntil(id string) time.Time {
	r.mu.Lock()
	c := r.byID[ConvID(id)]
	r.mu.Unlock()
	if c == nil {
		return time.Time{}
	}
	return c.resumeDeadline()
}

// DeliverResume attaches a resumed carrier to id.
func (r *Registry) DeliverResume(id ConvID, conn transport.Transport, sess *session.Session) error {
	r.mu.Lock()
	c := r.byID[id]
	r.mu.Unlock()
	if c == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return ErrUnknownConv
	}
	c.DeliverResume(conn, sess)
	return nil
}

// StatusLines returns one status line per live conversation.
func (r *Registry) StatusLines() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.byID))
	for id, c := range r.byID {
		mark := "  "
		if r.focus.set && r.focus.id == id {
			mark = " *"
		}
		resume, unread := c.statusBits()
		state := "live"
		if resume {
			state = "resume"
		}
		line := mark + " " + string(id) + " " + c.peer + " " + state
		if unread > 0 {
			line += " " + strconv.Itoa(unread)
		}
		out = append(out, line)
	}
	sort.Strings(out)
	return out
}

// Events returns the conversation event channel.
func (r *Registry) Events() <-chan ConvEvent {
	return r.events
}

func (r *Registry) noteUnread(id ConvID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.focus.set && r.focus.id == id {
		return
	}
	c := r.byID[id]
	if c == nil {
		return
	}
	c.stateMu.Lock()
	c.unread++
	c.stateMu.Unlock()
}

func (r *Registry) remove(id ConvID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.byID, id)
	if !r.focus.set || r.focus.id != id {
		return
	}
	r.focus = convFocus{}
	for other := range r.byID {
		r.focus = convFocus{id: other, set: true}
		return
	}
}
