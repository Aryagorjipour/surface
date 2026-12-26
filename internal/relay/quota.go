package relay

import (
	"errors"
	"log/slog"
	"net"
	"sync"

	"github.com/pion/turn/v5"
)

// ErrQuotaExceeded is returned when a relay write is refused because the
// identity has used its byte quota.
var ErrQuotaExceeded = errors.New("relay byte quota exceeded")

type quotaState struct {
	acct    *ByteAccountant
	pubkey  string
	entID   string
	quota   int64
	logger  *slog.Logger
	hitOnce sync.Once
}

func (s *quotaState) allow(n int64) bool {
	if s == nil {
		return true
	}
	if n < 0 {
		n = 0
	}
	if s.acct == nil {
		return true
	}
	if s.acct.TryAdd(s.pubkey, s.entID, n, s.quota) {
		return true
	}
	used := s.acct.Bytes(s.pubkey, s.entID)
	s.hitOnce.Do(func() {
		s.acct.MarkQuota(s.pubkey, s.entID)
		if s.logger != nil {
			s.logger.Info("relay quota exceeded",
				"pubkey", s.pubkey,
				"entitlement_id", s.entID,
				"quota", s.quota,
				"used", used,
			)
		}
	})
	return false
}

type quotaPacketConn struct {
	net.PacketConn
	state *quotaState
}

func (c *quotaPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if c.state.allow(int64(n)) {
			return n, addr, nil
		}
	}
}

func (c *quotaPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if !c.state.allow(int64(len(p))) {
		return 0, ErrQuotaExceeded
	}
	return c.PacketConn.WriteTo(p, addr)
}

type quotaConn struct {
	net.Conn
	state *quotaState
}

func (c *quotaConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.state.allow(int64(n)) {
		return 0, ErrQuotaExceeded
	}
	return n, err
}

func (c *quotaConn) Write(p []byte) (int, error) {
	if !c.state.allow(int64(len(p))) {
		return 0, ErrQuotaExceeded
	}
	return c.Conn.Write(p)
}

type quotaListener struct {
	net.Listener
	state *quotaState
}

func (l *quotaListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &quotaConn{Conn: conn, state: l.state}, nil
}

// quotaGenerator wraps a pion RelayAddressGenerator with per-identity
// byte accounting and quota enforcement.
type quotaGenerator struct {
	inner  turn.RelayAddressGenerator
	server *Server
}

func (g *quotaGenerator) Validate() error {
	if g == nil || g.inner == nil {
		return errors.New("relay address generator required")
	}
	return g.inner.Validate()
}

func (g *quotaGenerator) AllocatePacketConn(conf turn.AllocateListenerConfig) (net.PacketConn, net.Addr, error) {
	ent, err := g.server.admit(conf.UserID)
	if err != nil {
		return nil, nil, err
	}
	conn, addr, err := g.inner.AllocatePacketConn(conf)
	if err != nil {
		return nil, nil, err
	}
	return &quotaPacketConn{
		PacketConn: conn,
		state:      g.server.quotaState(ent),
	}, addr, nil
}

func (g *quotaGenerator) AllocateListener(conf turn.AllocateListenerConfig) (net.Listener, net.Addr, error) {
	ent, err := g.server.admit(conf.UserID)
	if err != nil {
		return nil, nil, err
	}
	ln, addr, err := g.inner.AllocateListener(conf)
	if err != nil {
		return nil, nil, err
	}
	return &quotaListener{Listener: ln, state: g.server.quotaState(ent)}, addr, nil
}

func (g *quotaGenerator) AllocateConn(conf turn.AllocateConnConfig) (net.Conn, error) {
	ent, err := g.server.admit(conf.UserID)
	if err != nil {
		return nil, err
	}
	conn, err := g.inner.AllocateConn(conf)
	if err != nil {
		return nil, err
	}
	return &quotaConn{Conn: conn, state: g.server.quotaState(ent)}, nil
}
