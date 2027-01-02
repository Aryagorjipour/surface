// Package connectorclient is the Connector HTTP client.
//
// A [Client] registers this identity, looks up peers, publishes and fetches
// X3DH prekey bundles, creates and decides connect requests, posts ICE
// signals, requests TURN relay credentials, stages offline mailbox drops,
// and talks to the shared-channel Delivery Service under /ds/.
// Session tokens come from X25519 proof of possession on /auth/challenge
// and /auth/verify. Peer identifiers are unpadded base64url X25519 identity
// public keys.
//
// This is a pre-release internal API. It is not yet tagged or released as a
// public module.
package connectorclient

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

const (
	sessionHeader       = "X-Surface-Session"
	mailboxKeyHeader    = "X-Surface-Mailbox-Key"
	sessionRotateHeader = "Surface-Session-Token"
	sessionRotateExp    = "Surface-Session-Expires"
	sessionSkew         = 5 * time.Second
	maxBody             = 1 << 20
	tracerName          = "github.com/Aryagorjipour/surface/pkg/connectorclient"
)

// MailboxAuth supplies the mailbox key and challenge proof bound to a session.
type MailboxAuth interface {
	// MailboxPublic returns the mailbox recipient key text.
	MailboxPublic() string
	// ProveMailbox returns the mailbox key and a proof for one auth challenge.
	ProveMailbox(serverPub, challengeID, nonce, clientPub string) (key, proof string, err error)
}

// Config constructs a [Client].
// Identity is required. A nil HTTPClient uses http.DefaultClient.
// A nil TracerProvider uses a no-op provider.
type Config struct {
	// BaseURL is the connector origin, without a trailing slash requirement.
	BaseURL string
	// Identity is this client's X25519 identity private key.
	Identity *ecdh.PrivateKey
	// JoinToken is the optional network-join bearer token.
	JoinToken string
	// HTTPClient sends connector requests. Nil uses http.DefaultClient.
	HTTPClient *http.Client
	// Timeout, when positive, is applied to a copy of HTTPClient.
	Timeout time.Duration
	// TracerProvider creates request spans. Nil uses noop.NewTracerProvider.
	TracerProvider trace.TracerProvider
	// Mailbox, when set, binds a mailbox key during auth verify and registration.
	Mailbox MailboxAuth
}

// Client talks to one Connector as one identity.
type Client struct {
	base     string
	identity *ecdh.PrivateKey
	join     string
	http     *http.Client
	tracer   trace.Tracer

	mu      sync.Mutex
	mailbox MailboxAuth
	token   string
	exp     time.Time
	now     func() time.Time
}

func (c *Client) clock() time.Time {
	if c == nil || c.now == nil {
		return time.Now()
	}
	return c.now()
}

// New returns a Client for cfg.
// Identity and BaseURL are required.
func New(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" || cfg.Identity == nil {
		return nil, ErrInvalid
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	if cfg.Timeout > 0 {
		clone := *httpClient
		clone.Timeout = cfg.Timeout
		httpClient = &clone
	}
	tp := cfg.TracerProvider
	if tp == nil {
		tp = noop.NewTracerProvider()
	}
	return &Client{
		base:     strings.TrimRight(cfg.BaseURL, "/"),
		identity: cfg.Identity,
		join:     cfg.JoinToken,
		http:     httpClient,
		tracer:   tp.Tracer(tracerName),
		mailbox:  cfg.Mailbox,
	}, nil
}

// SetMailbox replaces the mailbox auth helper used on verify and register.
func (c *Client) SetMailbox(m MailboxAuth) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.mailbox = m
	c.mu.Unlock()
}

// PublicKey returns this client's identity public key in unpadded base64url.
func (c *Client) PublicKey() string {
	if c == nil || c.identity == nil {
		return ""
	}
	return session.PublicText(c.identity.PublicKey())
}

// SessionExpiry returns the cached session expiry. A zero time means unknown.
func (c *Client) SessionExpiry() time.Time {
	if c == nil {
		return time.Time{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.exp
}

// Session returns a cached session token, refreshing it when it is missing or near expiry.
func (c *Client) Session(ctx context.Context) (string, error) {
	if c == nil {
		return "", ErrInvalid
	}
	c.mu.Lock()
	token := c.token
	exp := c.exp
	c.mu.Unlock()
	if token != "" && c.clock().Before(exp.Add(-sessionSkew)) {
		return token, nil
	}
	return c.RefreshSession(ctx)
}

// RefreshSession runs proof of possession and stores the new session token.
func (c *Client) RefreshSession(ctx context.Context) (string, error) {
	if c == nil || c.identity == nil {
		return "", ErrInvalid
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pub := c.PublicKey()
	body, err := json.Marshal(map[string]string{"public_key": pub})
	if err != nil {
		return "", err
	}
	var chal challengeReply
	if err := c.doJSON(ctx, http.MethodPost, "/auth/challenge", body, false, &chal); err != nil {
		return "", err
	}
	proof, err := session.ProveChallenge(c.identity, chal.ServerPublicKey, chal.ChallengeID, chal.Nonce, pub)
	if err != nil {
		return "", err
	}
	verify := map[string]string{
		"challenge_id": chal.ChallengeID,
		"public_key":   pub,
		"proof":        proof,
	}
	c.mu.Lock()
	mailbox := c.mailbox
	c.mu.Unlock()
	if mailbox != nil {
		mailboxKey, mailboxProof, err := mailbox.ProveMailbox(chal.ServerPublicKey, chal.ChallengeID, chal.Nonce, pub)
		if err != nil {
			return "", err
		}
		verify["mailbox_key"] = mailboxKey
		verify["mailbox_proof"] = mailboxProof
	}
	verifyBody, err := json.Marshal(verify)
	if err != nil {
		return "", err
	}
	var verified verifyReply
	if err := c.doJSON(ctx, http.MethodPost, "/auth/verify", verifyBody, false, &verified); err != nil {
		return "", err
	}
	if verified.SessionToken == "" || verified.PublicKey != pub {
		return "", ErrForbidden
	}
	c.mu.Lock()
	c.token = verified.SessionToken
	c.exp = verified.ExpiresAt
	c.mu.Unlock()
	return verified.SessionToken, nil
}

type challengeReply struct {
	ChallengeID     string    `json:"challenge_id"`
	Nonce           string    `json:"nonce"`
	ServerPublicKey string    `json:"server_public_key"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type verifyReply struct {
	SessionToken string    `json:"session_token"`
	PublicKey    string    `json:"public_key"`
	ExpiresAt    time.Time `json:"expires_at"`
}

func (c *Client) doJSON(ctx context.Context, method, path string, body []byte, auth bool, dest any) error {
	raw, err := c.do(ctx, method, path, body, auth, "")
	if err != nil {
		return err
	}
	if dest == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dest); err != nil {
		return err
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, auth bool, mailboxKey string) ([]byte, error) {
	return c.doRetry(ctx, method, path, body, auth, mailboxKey, true)
}

func (c *Client) doRetry(ctx context.Context, method, path string, body []byte, auth bool, mailboxKey string, retry bool) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalid
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, span := c.tracer.Start(ctx, method+" "+path)
	defer span.End()

	sessionToken := ""
	if auth {
		token, err := c.Session(ctx)
		if err != nil {
			return nil, err
		}
		sessionToken = token
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return nil, err
	}
	if c.join != "" {
		req.Header.Set("Authorization", "Bearer "+c.join)
	}
	if sessionToken != "" {
		req.Header.Set(sessionHeader, sessionToken)
	}
	if mailboxKey != "" {
		req.Header.Set(mailboxKeyHeader, mailboxKey)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	if auth {
		c.takeRotated(resp.Header)
	}
	if retry && auth && resp.StatusCode == http.StatusUnauthorized {
		if _, err := c.RefreshSession(ctx); err != nil {
			return nil, err
		}
		return c.doRetry(ctx, method, path, body, auth, mailboxKey, false)
	}
	if err := mapStatusBody(resp.StatusCode, raw); err != nil {
		return raw, err
	}
	return raw, nil
}

func (c *Client) takeRotated(h http.Header) {
	if c == nil || h == nil {
		return
	}
	token := strings.TrimSpace(h.Get(sessionRotateHeader))
	if token == "" {
		return
	}
	expText := strings.TrimSpace(h.Get(sessionRotateExp))
	exp, err := time.Parse(time.RFC3339, expText)
	if err != nil {
		return
	}
	c.mu.Lock()
	if !exp.After(c.exp) {
		c.mu.Unlock()
		return
	}
	c.token = token
	c.exp = exp
	c.mu.Unlock()
}
