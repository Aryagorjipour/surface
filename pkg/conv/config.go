package conv

import (
	"context"
	"crypto/ecdh"
	"time"

	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

const (
	// DefaultAttemptBudget is how long a connect attempt may run after accept.
	DefaultAttemptBudget = 20 * time.Second
	// DefaultDialTimeout is how long one direct dial may take.
	DefaultDialTimeout = 2 * time.Second
	// DefaultAcceptPoll is the wait between accept-status polls.
	DefaultAcceptPoll = time.Second
	// DefaultPunchEvery is the UDP ticket and offer retry interval.
	DefaultPunchEvery = 100 * time.Millisecond
	// DefaultResumeWindow is how long a broken conversation waits to resume.
	DefaultResumeWindow = 60 * time.Second
	// DefaultMaxChats is the default concurrent conversation ceiling.
	DefaultMaxChats = 4

	tracerName = "github.com/Aryagorjipour/surface/pkg/conv"
)

// DirectDialer opens a direct [transport.Transport] to a peer listen address.
type DirectDialer interface {
	// Dial connects to addr and returns a frame carrier.
	Dial(ctx context.Context, addr string) (transport.Transport, error)
}

// PunchDialer opens a UDP-punched [transport.Transport].
type PunchDialer interface {
	// Establish posts tickets through postTicket and returns a datagram carrier
	// and the observed peer address.
	Establish(ctx context.Context, postTicket func(context.Context, string) string) (transport.Transport, string, error)
}

// RelayDialer opens a relay [transport.Transport] for one pairing token.
type RelayDialer interface {
	// Dial connects to the relay and writes token.
	Dial(ctx context.Context, token string) (transport.Transport, error)
}

// ICEConnect is one request-scoped ICE attempt.
type ICEConnect struct {
	// RequestID is the accepted connect request.
	RequestID string
	// Controlling is true for the connect dialer.
	Controlling bool
	// Key seals ICE frames with the request handshake key.
	Key session.HandshakeKey
}

// ICEDialer opens a pion ICE [transport.Transport] for one request.
type ICEDialer interface {
	// Establish exchanges ICE signals and returns a framed carrier.
	Establish(ctx context.Context, req ICEConnect) (transport.Transport, error)
}

// Connector is the subset of the Connector client used by attempt orchestration.
type Connector interface {
	// Lookup returns the peer record for key.
	Lookup(ctx context.Context, key string) (*connectorclient.Peer, error)
	// PunchTicket posts ticket for request id and returns the observed peer address.
	PunchTicket(ctx context.Context, id, ticket string) (string, error)
	// PunchDone tells the connector that punch traversal for id has finished.
	PunchDone(ctx context.Context, id string) error
}

// BeginChatFunc attaches an admitted conversation.
// It returns false when the conversation cannot be attached.
type BeginChatFunc func(conn transport.Transport, sess *session.Session, dialer bool, addr string, id ConvID, peer string, bootstrap bool, until time.Time) bool

// Config constructs a [Node].
// A nil TracerProvider uses a no-op provider.
// Zero durations and MaxChats take the package defaults.
type Config struct {
	// Parent is the registry lifetime. Nil uses context.Background.
	Parent context.Context
	// MaxChats is the concurrent conversation ceiling.
	MaxChats int
	// ResumeWindow is how long a broken conversation waits to resume.
	ResumeWindow time.Duration
	// AttemptBudget is how long a connect attempt may run.
	AttemptBudget time.Duration
	// DialTimeout is how long one direct dial may take.
	DialTimeout time.Duration
	// AcceptPoll is the wait between accept-status polls.
	AcceptPoll time.Duration
	// PunchEvery is the UDP offer retry interval.
	PunchEvery time.Duration
	// TracerProvider creates handshake spans. Nil uses noop.NewTracerProvider.
	TracerProvider trace.TracerProvider
	// Direct dials a peer listen address.
	Direct DirectDialer
	// Punch opens a UDP-punched carrier. Nil skips punch.
	Punch PunchDialer
	// Relay opens a relay carrier. Nil skips relay.
	Relay RelayDialer
	// ICE opens a pion ICE carrier. Nil skips ICE.
	ICE ICEDialer
	// Connector looks up peers and posts punch tickets.
	Connector Connector
	// Identity is this client's X25519 identity private key.
	Identity *ecdh.PrivateKey
	// RelayAddr, when set, splits the punch handshake budget with relay.
	RelayAddr string
	// LookupAddr returns a peer listen address. Nil uses Connector.Lookup.
	LookupAddr func(key string) string
	// HandshakeIDs returns the identity keys bound to a request.
	HandshakeIDs func(id string) (callerID, targetID string)
	// CallerFor returns the peer key for an incoming request.
	CallerFor func(id string) string
	// Readable reports whether a request is still accepted.
	Readable func(id string) bool
	// Say reports a user-facing line.
	Say func(text string)
	// BeginChat attaches an admitted conversation.
	BeginChat BeginChatFunc
	// OnAttemptEnd runs after an attempt finishes, whether or not a chat started.
	OnAttemptEnd func()
	// LivePQOnly refuses classical wire-v2 live sessions.
	LivePQOnly bool
	// KnownV3 reports whether a peer identity already completed wire-v3.
	KnownV3 func(peerIdentity string) bool
	// RecordV3 persists that a peer identity completed wire-v3.
	RecordV3 func(peerIdentity string)
}

func (c Config) withDefaults() Config {
	if c.Parent == nil {
		c.Parent = context.Background()
	}
	if c.MaxChats < 1 {
		c.MaxChats = DefaultMaxChats
	}
	if c.ResumeWindow <= 0 {
		c.ResumeWindow = DefaultResumeWindow
	}
	if c.AttemptBudget <= 0 {
		c.AttemptBudget = DefaultAttemptBudget
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = DefaultDialTimeout
	}
	if c.AcceptPoll <= 0 {
		c.AcceptPoll = DefaultAcceptPoll
	}
	if c.PunchEvery <= 0 {
		c.PunchEvery = DefaultPunchEvery
	}
	if c.TracerProvider == nil {
		c.TracerProvider = noop.NewTracerProvider()
	}
	return c
}
