package conv

import (
	"context"
	"crypto/ecdh"
	"sync"
	"time"
)

// Node owns a registry, a handshake gate, and connect-attempt orchestration.
type Node struct {
	cfg      Config
	registry *Registry
	gate     *Gate

	mu     sync.Mutex
	direct DirectDialer
	punch  PunchDialer
	relay  RelayDialer
	ice    ICEDialer

	fallbackNoted bool
}

// New returns a Node for cfg.
func New(cfg Config) *Node {
	cfg = cfg.withDefaults()
	n := &Node{
		cfg:      cfg,
		registry: NewRegistryDialer(cfg.Parent, cfg.MaxChats, cfg.ResumeWindow, cfg.Direct),
		gate:     NewGate(cfg.TracerProvider),
		direct:   cfg.Direct,
		punch:    cfg.Punch,
		relay:    cfg.Relay,
		ice:      cfg.ICE,
	}
	if cfg.Readable != nil {
		n.gate.SetReadable(cfg.Readable)
	}
	n.gate.SetLivePolicy(LivePolicy{PQOnly: cfg.LivePQOnly, KnownV3: cfg.KnownV3, RecordV3: cfg.RecordV3, Say: cfg.Say})
	n.gate.SetUntil(n.registry.ResumeUntil)
	n.gate.SetBootstrapOK(func(id string) bool {
		return n.registry.BootstrapOpen(ConvID(id))
	})
	return n
}

// Registry returns the conversation registry.
func (n *Node) Registry() *Registry {
	if n == nil {
		return nil
	}
	return n.registry
}

// Gate returns the handshake gate.
func (n *Node) Gate() *Gate {
	if n == nil {
		return nil
	}
	return n.gate
}

// SetDirect replaces the direct dialer used for later attempts and resumes.
func (n *Node) SetDirect(d DirectDialer) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.direct = d
	n.mu.Unlock()
	if n.registry != nil {
		n.registry.mu.Lock()
		n.registry.direct = d
		n.registry.mu.Unlock()
	}
}

// SetPunch replaces the punch dialer.
func (n *Node) SetPunch(d PunchDialer) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.punch = d
	n.mu.Unlock()
}

// SetICE replaces the ICE dialer.
func (n *Node) SetICE(d ICEDialer) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.ice = d
	n.mu.Unlock()
}

// SetRelay replaces the relay dialer and address used for budget splitting.
func (n *Node) SetRelay(d RelayDialer, addr string) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.relay = d
	n.cfg.RelayAddr = addr
	n.mu.Unlock()
}

// SetConnector replaces the connector client used for lookup and punch tickets.
func (n *Node) SetConnector(c Connector) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.cfg.Connector = c
	n.mu.Unlock()
}

// SetIdentity replaces the identity private key used for relay tokens.
func (n *Node) SetIdentity(id *ecdh.PrivateKey) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.cfg.Identity = id
	n.mu.Unlock()
}

// SetTimings replaces the attempt budget, dial timeout, and accept poll.
// Zero values keep the current setting.
func (n *Node) SetTimings(budget, dial, poll time.Duration) {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if budget > 0 {
		n.cfg.AttemptBudget = budget
	}
	if dial > 0 {
		n.cfg.DialTimeout = dial
	}
	if poll > 0 {
		n.cfg.AcceptPoll = poll
	}
}

// AttemptBudget returns the configured attempt budget.
func (n *Node) AttemptBudget() time.Duration {
	if n == nil {
		return DefaultAttemptBudget
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cfg.AttemptBudget
}

// DialTimeout returns the configured direct dial timeout.
func (n *Node) DialTimeout() time.Duration {
	if n == nil {
		return DefaultDialTimeout
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cfg.DialTimeout
}

// AcceptPoll returns the configured accept poll interval.
func (n *Node) AcceptPoll() time.Duration {
	if n == nil {
		return DefaultAcceptPoll
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cfg.AcceptPoll
}

// Parent returns the node lifetime context.
func (n *Node) Parent() context.Context {
	if n == nil || n.cfg.Parent == nil {
		return context.Background()
	}
	return n.cfg.Parent
}
