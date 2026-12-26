package transportadapters

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/stun/v4"
)

const (
	iceNonceBytes   = 12
	iceSealOverhead = iceNonceBytes + 16
	iceFrameLabel   = "surface-ice-frame-v1"
	icePollEvery    = 40 * time.Millisecond
)

// ICEConfig constructs one ICE agent and the framed Transport around it.
type ICEConfig struct {
	// URLs are STUN or TURN URIs such as stun:host:3478 or turn:host:3478.
	URLs []string
	// Username and Password are TURN credentials. Empty skips TURN auth.
	Username string
	Password string
	// CandidateTypes limits gathered candidates. Empty uses host, srflx, and relay.
	CandidateTypes []ice.CandidateType
	// RelayOnly gathers only relay candidates.
	RelayOnly bool
	// IncludeLoopback gathers 127.0.0.1 and ::1 host candidates.
	IncludeLoopback bool
	// Controlling is true for the ICE controlling agent (the connect dialer).
	Controlling bool
	// HandshakeKey seals every session frame so the ICE path carries no
	// plaintext request id, peer name, or chat text.
	HandshakeKey session.HandshakeKey
}

// ICESignaler posts and fetches request-scoped ICE credentials and candidates.
type ICESignaler interface {
	PostICE(ctx context.Context, ufrag, pwd string, candidates []string) error
	GetICE(ctx context.Context) (ufrag, pwd string, candidates []string, err error)
}

// ICE is a length-prefixed [transport.Transport] over one pion ICE connection.
type ICE struct {
	conn  *ice.Conn
	agent *ice.Agent
	aead  cipher.AEAD
	mu    sync.Mutex
	once  sync.Once
}

// NewICE returns a Transport that reads and writes sealed length-prefixed frames on conn.
func NewICE(conn *ice.Conn, agent *ice.Agent, key session.HandshakeKey) (*ICE, error) {
	if conn == nil || agent == nil {
		return nil, fmt.Errorf("refused")
	}
	aead, err := iceAEAD(key)
	if err != nil {
		return nil, err
	}
	return &ICE{conn: conn, agent: agent, aead: aead}, nil
}

func iceAEAD(key session.HandshakeKey) (cipher.AEAD, error) {
	raw, err := hkdf.Key(sha256.New, key[:], nil, iceFrameLabel, 32)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Read returns the next session frame.
func (i *ICE) Read(ctx context.Context) ([]byte, error) {
	if i == nil || i.conn == nil {
		return nil, transport.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = i.conn.SetReadDeadline(time.Now()) })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = i.conn.SetReadDeadline(deadline)
	} else {
		_ = i.conn.SetReadDeadline(time.Time{})
	}
	buf := make([]byte, MaxCarrierMessage+iceSealOverhead+4)
	n, err := i.conn.Read(buf)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return i.openFrame(buf[:n])
}

// Write sends one session frame.
func (i *ICE) Write(ctx context.Context, frame []byte) error {
	if i == nil || i.conn == nil {
		return transport.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sealed, err := i.sealFrame(frame)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = i.conn.SetWriteDeadline(time.Now()) })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = i.conn.SetWriteDeadline(deadline)
	} else {
		_ = i.conn.SetWriteDeadline(time.Time{})
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	_, err = i.conn.Write(sealed)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
	return nil
}

func (i *ICE) sealFrame(frame []byte) ([]byte, error) {
	if len(frame) < 1 || len(frame) > MaxCarrierMessage {
		return nil, fmt.Errorf("refused")
	}
	nonce := make([]byte, iceNonceBytes)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := i.aead.Seal(nil, nonce, frame, nil)
	out := make([]byte, 4+len(nonce)+len(ct))
	binary.BigEndian.PutUint32(out[:4], uint32(len(nonce)+len(ct)))
	copy(out[4:], nonce)
	copy(out[4+len(nonce):], ct)
	return out, nil
}

func (i *ICE) openFrame(packet []byte) ([]byte, error) {
	if len(packet) < 4+iceNonceBytes+16 {
		return nil, fmt.Errorf("refused")
	}
	n := binary.BigEndian.Uint32(packet[:4])
	if int(n) != len(packet)-4 || n < iceNonceBytes+16 {
		return nil, fmt.Errorf("refused")
	}
	nonce := packet[4 : 4+iceNonceBytes]
	plain, err := i.aead.Open(nil, nonce, packet[4+iceNonceBytes:], nil)
	if err != nil {
		return nil, fmt.Errorf("refused")
	}
	if len(plain) < 1 || len(plain) > MaxCarrierMessage {
		return nil, fmt.Errorf("refused")
	}
	return plain, nil
}

// Close closes the ICE connection and the agent. A second Close returns nil.
func (i *ICE) Close() error {
	if i == nil {
		return nil
	}
	var err error
	i.once.Do(func() {
		if i.conn != nil {
			err = i.conn.Close()
		}
		if i.agent != nil {
			if closeErr := i.agent.Close(); err == nil {
				err = closeErr
			}
		}
	})
	return err
}

// EstablishICE gathers candidates, exchanges signals, and returns a framed Transport.
func EstablishICE(ctx context.Context, cfg ICEConfig, signaler ICESignaler) (transport.Transport, error) {
	if signaler == nil {
		return nil, fmt.Errorf("refused")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	agent, err := newICEAgent(cfg)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = agent.Close()
		}
	}()

	var candMu sync.Mutex
	var pending []string
	if err := agent.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			return
		}
		candMu.Lock()
		pending = append(pending, c.Marshal())
		candMu.Unlock()
	}); err != nil {
		return nil, err
	}
	if err := agent.GatherCandidates(); err != nil {
		return nil, err
	}
	ufrag, pwd, err := agent.GetLocalUserCredentials()
	if err != nil {
		return nil, err
	}

	var seenMu sync.Mutex
	seenRemote := map[string]struct{}{}
	postLocal := func() error {
		candMu.Lock()
		cands := append([]string(nil), pending...)
		candMu.Unlock()
		return signaler.PostICE(ctx, ufrag, pwd, cands)
	}
	if err := postLocal(); err != nil {
		return nil, err
	}

	var remoteUfrag, remotePwd string
	tick := time.NewTicker(icePollEvery)
	defer tick.Stop()
	for remoteUfrag == "" || remotePwd == "" {
		if err := postLocal(); err != nil {
			return nil, err
		}
		ru, rp, cands, err := signaler.GetICE(ctx)
		if err != nil {
			return nil, err
		}
		if err := addRemoteCandidates(agent, cands, seenRemote, &seenMu); err != nil {
			return nil, err
		}
		if ru != "" && rp != "" {
			remoteUfrag, remotePwd = ru, rp
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tick.C:
		}
	}

	pollCtx, stopPoll := context.WithCancel(ctx)
	defer stopPoll()
	go func() {
		poll := time.NewTicker(icePollEvery)
		defer poll.Stop()
		for {
			select {
			case <-pollCtx.Done():
				return
			case <-poll.C:
				_ = postLocal()
				_, _, cands, err := signaler.GetICE(pollCtx)
				if err != nil {
					continue
				}
				_ = addRemoteCandidates(agent, cands, seenRemote, &seenMu)
			}
		}
	}()

	var conn *ice.Conn
	if cfg.Controlling {
		conn, err = agent.Dial(ctx, remoteUfrag, remotePwd)
	} else {
		conn, err = agent.Accept(ctx, remoteUfrag, remotePwd)
	}
	stopPoll()
	if err != nil {
		return nil, err
	}
	link, err := NewICE(conn, agent, cfg.HandshakeKey)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	keep = true
	return link, nil
}

func addRemoteCandidates(agent *ice.Agent, cands []string, seen map[string]struct{}, mu *sync.Mutex) error {
	for _, raw := range cands {
		mu.Lock()
		_, ok := seen[raw]
		mu.Unlock()
		if ok {
			continue
		}
		cand, err := ice.UnmarshalCandidate(raw)
		if err != nil {
			return err
		}
		if err := agent.AddRemoteCandidate(cand); err != nil {
			return err
		}
		mu.Lock()
		seen[raw] = struct{}{}
		mu.Unlock()
	}
	return nil
}

func newICEAgent(cfg ICEConfig) (*ice.Agent, error) {
	opts := []ice.AgentOption{
		ice.WithNetworkTypes([]ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}),
		ice.WithLoggerFactory(&logging.DefaultLoggerFactory{DefaultLogLevel: logging.LogLevelDisabled}),
	}
	if cfg.IncludeLoopback {
		opts = append(opts, ice.WithIncludeLoopback())
	}
	switch {
	case cfg.RelayOnly:
		opts = append(opts, ice.WithCandidateTypes([]ice.CandidateType{ice.CandidateTypeRelay}))
	case len(cfg.CandidateTypes) > 0:
		opts = append(opts, ice.WithCandidateTypes(cfg.CandidateTypes))
	}
	urls, err := parseICEURLs(cfg.URLs, cfg.Username, cfg.Password)
	if err != nil {
		return nil, err
	}
	if len(urls) > 0 {
		opts = append(opts, ice.WithUrls(urls))
	}
	return ice.NewAgentWithOptions(opts...)
}

func parseICEURLs(raw []string, username, password string) ([]*stun.URI, error) {
	var out []*stun.URI
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		uri, err := stun.ParseURI(item)
		if err != nil {
			return nil, err
		}
		if uri.Scheme == stun.SchemeTypeTURN || uri.Scheme == stun.SchemeTypeTURNS {
			uri.Username = username
			uri.Password = password
		}
		out = append(out, uri)
	}
	return out, nil
}

var _ transport.Transport = (*ICE)(nil)
