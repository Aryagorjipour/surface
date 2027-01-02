package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

const (
	defaultRealm                 = "surface"
	defaultMaxAllocationsPerUser = 4
)

// Config constructs a [Server].
type Config struct {
	ListenAddr            string
	ListenTCP             string
	PublicIP              net.IP
	Realm                 string
	SharedSecret          string
	Entitlements          EntitlementStore
	Policy                Policy
	Accountant            *ByteAccountant
	MaxAllocationsPerUser int
	DefaultQuota          int64
	Logger                *slog.Logger
	Now                   func() time.Time
	// PacketTap, when set, receives a copy of every UDP datagram that
	// enters or leaves the relay listen socket. The copy is for tests.
	// The accountant still records byte counts only.
	PacketTap func([]byte)
	// AllowPrivatePeers permits CreatePermission and ChannelBind to
	// loopback, private, link-local, CGNAT, and the relay's own
	// addresses. The default refuses those peers. Multicast, broadcast,
	// unspecified, and reserved addresses stay refused.
	AllowPrivatePeers bool
}

// Server is a pion/turn relay with entitlement gating, peer permission
// filtering, and byte accounting.
type Server struct {
	cfg      Config
	turn     *turn.Server
	udp      net.PacketConn
	tcp      net.Listener
	allocs   sync.Map
	closed   atomic.Bool
	closeMu  sync.Mutex
	closeErr error
}

// Listen starts a TURN server from cfg.
func Listen(cfg Config) (*Server, error) {
	if cfg.SharedSecret == "" {
		return nil, errors.New("relay shared secret required")
	}
	if cfg.PublicIP == nil {
		return nil, errors.New("relay public IP required")
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:3478"
	}
	if cfg.Realm == "" {
		cfg.Realm = defaultRealm
	}
	if cfg.Policy == "" {
		cfg.Policy = PolicyPaidOnly
	}
	if cfg.Accountant == nil {
		cfg.Accountant = NewByteAccountant()
	}
	if cfg.MaxAllocationsPerUser <= 0 {
		cfg.MaxAllocationsPerUser = defaultMaxAllocationsPerUser
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Entitlements == nil {
		cfg.Entitlements = NewMemoryEntitlementStore()
	}

	udp, err := net.ListenPacket("udp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	if cfg.PacketTap != nil {
		udp = &tapPacketConn{PacketConn: udp, tap: cfg.PacketTap}
	}

	s := &Server{cfg: cfg, udp: udp}
	gen := &quotaGenerator{
		inner: &turn.RelayAddressGeneratorStatic{
			RelayAddress: cfg.PublicIP,
			Address:      listenIP(udp.LocalAddr()),
		},
		server: s,
	}

	packetCfgs := []turn.PacketConnConfig{{
		PacketConn:            udp,
		RelayAddressGenerator: gen,
		PermissionHandler:     s.permissionHandler,
	}}

	var listenerCfgs []turn.ListenerConfig
	if cfg.ListenTCP != "" {
		tcp, err := net.Listen("tcp", cfg.ListenTCP)
		if err != nil {
			_ = udp.Close()
			return nil, err
		}
		s.tcp = tcp
		listenerCfgs = []turn.ListenerConfig{{
			Listener:              tcp,
			RelayAddressGenerator: gen,
			PermissionHandler:     s.permissionHandler,
		}}
	}

	ts, err := turn.NewServer(turn.ServerConfig{
		Realm:             cfg.Realm,
		AuthHandler:       s.authHandler,
		QuotaHandler:      s.quotaHandler,
		PacketConnConfigs: packetCfgs,
		ListenerConfigs:   listenerCfgs,
		LoggerFactory:     logging.NewDefaultLoggerFactory(),
		EventHandler: turn.EventHandler{
			OnAllocationCreated: s.onAllocCreated,
			OnAllocationDeleted: s.onAllocDeleted,
		},
	})
	if err != nil {
		_ = udp.Close()
		if s.tcp != nil {
			_ = s.tcp.Close()
		}
		return nil, err
	}
	s.turn = ts
	return s, nil
}

func listenIP(addr net.Addr) string {
	if addr == nil {
		return "0.0.0.0"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil || host == "" || host == "::" {
		return "0.0.0.0"
	}
	return host
}

// Addr is the bound UDP address.
func (s *Server) Addr() net.Addr {
	if s == nil || s.udp == nil {
		return nil
	}
	return s.udp.LocalAddr()
}

// TCPAddr is the bound TCP address, or nil when TCP is not listening.
func (s *Server) TCPAddr() net.Addr {
	if s == nil || s.tcp == nil {
		return nil
	}
	return s.tcp.Addr()
}

// Realm is the TURN realm.
func (s *Server) Realm() string {
	if s == nil {
		return ""
	}
	return s.cfg.Realm
}

// Accountant returns the byte accountant.
func (s *Server) Accountant() *ByteAccountant {
	if s == nil {
		return nil
	}
	return s.cfg.Accountant
}

// Entitlements returns the entitlement store.
func (s *Server) Entitlements() EntitlementStore {
	if s == nil {
		return nil
	}
	return s.cfg.Entitlements
}

func (s *Server) clock() time.Time {
	if s != nil && s.cfg.Now != nil {
		return s.cfg.Now()
	}
	return time.Now()
}

func (s *Server) admit(pubkey string) (Entitlement, error) {
	if s == nil {
		return Entitlement{}, ErrNotEntitled
	}
	return Authorize(context.Background(), s.cfg.Entitlements, s.cfg.Policy, pubkey, s.cfg.DefaultQuota, s.clock())
}

func (s *Server) quotaState(ent Entitlement) *quotaState {
	return &quotaState{
		acct:   s.cfg.Accountant,
		pubkey: ent.PubKey,
		entID:  ent.EntitlementID,
		quota:  ent.ByteQuota,
		logger: s.cfg.Logger,
	}
}

func (s *Server) authHandler(ra *turn.RequestAttributes) (string, []byte, bool) {
	if s == nil || ra == nil || s.closed.Load() {
		return "", nil, false
	}
	pub, _, err := VerifyUsername(s.cfg.SharedSecret, ra.Username, s.clock())
	if err != nil {
		return "", nil, false
	}
	if _, err := s.admit(pub); err != nil {
		return "", nil, false
	}
	return pub, authKey(ra.Username, ra.Realm, s.cfg.SharedSecret), true
}

func (s *Server) permissionHandler(_ net.Addr, peerIP net.IP) bool {
	if s == nil || s.closed.Load() {
		return false
	}
	return peerAllowed(peerIP, s.cfg.AllowPrivatePeers, s.selfIPs()...)
}

func (s *Server) selfIPs() []net.IP {
	if s == nil {
		return nil
	}
	var out []net.IP
	if s.cfg.PublicIP != nil {
		out = append(out, s.cfg.PublicIP)
	}
	if ip := addrIP(s.Addr()); ip != nil {
		out = append(out, ip)
	}
	if ip := addrIP(s.TCPAddr()); ip != nil {
		out = append(out, ip)
	}
	return out
}

func addrIP(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

func (s *Server) quotaHandler(username, _ string, _ net.Addr) bool {
	if s == nil || s.closed.Load() {
		return false
	}
	if _, err := s.admit(username); err != nil {
		return false
	}
	n, _ := s.allocs.Load(username)
	count, _ := n.(int)
	return count < s.cfg.MaxAllocationsPerUser
}

func (s *Server) onAllocCreated(_, _ net.Addr, _, userID, _ string, _ net.Addr, _ int) {
	s.bumpAlloc(userID, 1)
}

func (s *Server) onAllocDeleted(_, _ net.Addr, _, userID, _ string) {
	s.bumpAlloc(userID, -1)
}

func (s *Server) bumpAlloc(userID string, delta int) {
	if s == nil || userID == "" {
		return
	}
	for {
		cur, _ := s.allocs.Load(userID)
		n, _ := cur.(int)
		next := n + delta
		if next < 0 {
			next = 0
		}
		if next == 0 {
			if cur == nil {
				return
			}
			if s.allocs.CompareAndDelete(userID, cur) {
				return
			}
			continue
		}
		if cur == nil {
			if _, loaded := s.allocs.LoadOrStore(userID, next); !loaded {
				return
			}
			continue
		}
		if s.allocs.CompareAndSwap(userID, cur, next) {
			return
		}
	}
}

// Close stops the TURN server. A second call is a no-op.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closed.Swap(true) {
		return s.closeErr
	}
	var errs []error
	if s.turn != nil {
		if err := s.turn.Close(); err != nil {
			errs = append(errs, err)
		}
	} else {
		if s.udp != nil {
			if err := s.udp.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if s.tcp != nil {
			if err := s.tcp.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) == 0 {
		return nil
	}
	s.closeErr = fmt.Errorf("relay close: %w", errs[0])
	return s.closeErr
}

type tapPacketConn struct {
	net.PacketConn
	tap func([]byte)
}

func (c *tapPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if n > 0 && c.tap != nil {
		c.tap(append([]byte(nil), p[:n]...))
	}
	return n, addr, err
}

func (c *tapPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > 0 && c.tap != nil {
		c.tap(append([]byte(nil), p...))
	}
	return c.PacketConn.WriteTo(p, addr)
}
