package relay

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

func startTestRelay(t *testing.T, cfg Config) *Server {
	t.Helper()
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.PublicIP == nil {
		cfg.PublicIP = net.ParseIP("127.0.0.1")
	}
	if cfg.SharedSecret == "" {
		cfg.SharedSecret = "test-relay-secret"
	}
	if cfg.Realm == "" {
		cfg.Realm = "surface"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	srv, err := Listen(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func turnClient(t *testing.T, srv *Server, username, password string) (*turn.Client, net.PacketConn, net.PacketConn) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	client, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: srv.Addr().String(),
		TURNServerAddr: srv.Addr().String(),
		Conn:           conn,
		Username:       username,
		Password:       password,
		Realm:          srv.Realm(),
		LoggerFactory:  logging.NewDefaultLoggerFactory(),
	})
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := client.Listen(); err != nil {
		client.Close()
		_ = conn.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		client.Close()
		_ = conn.Close()
	})
	return client, conn, nil
}

func allocateTURNErr(srv *Server, username, password string) error {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	client, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: srv.Addr().String(),
		TURNServerAddr: srv.Addr().String(),
		Conn:           conn,
		Username:       username,
		Password:       password,
		Realm:          srv.Realm(),
		LoggerFactory:  logging.NewDefaultLoggerFactory(),
	})
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.Listen(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	relayConn, err := client.AllocateWithContext(ctx)
	if err != nil {
		return err
	}
	_ = relayConn.Close()
	return nil
}

func grantPaid(t *testing.T, store EntitlementStore, pub string, quota int64) {
	t.Helper()
	if err := store.Grant(context.Background(), Entitlement{
		PubKey:        pub,
		Plan:          PlanPaid,
		Active:        true,
		ByteQuota:     quota,
		EntitlementID: "paid-1",
	}); err != nil {
		t.Fatal(err)
	}
}

func TestExpiredAndForgedCredentialsRejected(t *testing.T) {
	store := NewMemoryEntitlementStore()
	pub := testPub(t)
	grantPaid(t, store, pub, 0)
	srv := startTestRelay(t, Config{Entitlements: store, Policy: PolicyPaidOnly})

	expired, err := IssueCredentials(srv.cfg.SharedSecret, pub, time.Minute, time.Now().Add(-2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := allocateTURNErr(srv, expired.Username, expired.Password); err == nil {
		t.Fatal("expired credentials allocated")
	}

	live, err := IssueCredentials(srv.cfg.SharedSecret, pub, time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := allocateTURNErr(srv, live.Username, "forged-password"); err == nil {
		t.Fatal("forged credentials allocated")
	}
	if err := allocateTURNErr(srv, live.Username, live.Password); err != nil {
		t.Fatalf("valid credentials: %v", err)
	}
}

func TestRevokeBlocksNewAllocations(t *testing.T) {
	store := NewMemoryEntitlementStore()
	pub := testPub(t)
	grantPaid(t, store, pub, 0)
	srv := startTestRelay(t, Config{Entitlements: store, Policy: PolicyPaidOnly})
	creds, err := IssueCredentials(srv.cfg.SharedSecret, pub, 10*time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := allocateTURNErr(srv, creds.Username, creds.Password); err != nil {
		t.Fatalf("before revoke: %v", err)
	}
	if err := store.Revoke(context.Background(), pub); err != nil {
		t.Fatal(err)
	}
	if err := allocateTURNErr(srv, creds.Username, creds.Password); err == nil {
		t.Fatal("revoked identity allocated with unexpired credentials")
	}
}

func TestPolicyOpenAllowsUnentitledIdentity(t *testing.T) {
	store := NewMemoryEntitlementStore()
	pub := testPub(t)
	srv := startTestRelay(t, Config{Entitlements: store, Policy: PolicyOpen, DefaultQuota: 1 << 20})
	creds, err := IssueCredentials(srv.cfg.SharedSecret, pub, time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := allocateTURNErr(srv, creds.Username, creds.Password); err != nil {
		t.Fatalf("open policy: %v", err)
	}
}

func TestRelayRoundTripByteAccounting(t *testing.T) {
	store := NewMemoryEntitlementStore()
	pub := testPub(t)
	grantPaid(t, store, pub, 0)
	acct := NewByteAccountant()
	srv := startTestRelay(t, Config{Entitlements: store, Policy: PolicyPaidOnly, Accountant: acct, AllowPrivatePeers: true})
	creds, err := IssueCredentials(srv.cfg.SharedSecret, pub, time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	client, _, _ := turnClient(t, srv, creds.Username, creds.Password)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	relayConn, err := client.AllocateWithContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relayConn.Close() }()

	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()

	if err := client.CreatePermission(peer.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	out := bytes.Repeat([]byte("A"), 120)
	in := bytes.Repeat([]byte("B"), 80)
	if _, err := relayConn.WriteTo(out, peer.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, from, err := peer.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(out) || !bytes.Equal(buf[:n], out) {
		t.Fatalf("peer got %d bytes", n)
	}
	if _, err := peer.WriteTo(in, from); err != nil {
		t.Fatal(err)
	}

	_ = relayConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = relayConn.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(in) || !bytes.Equal(buf[:n], in) {
		t.Fatalf("client got %d bytes", n)
	}

	deadline := time.Now().Add(2 * time.Second)
	var usage Usage
	for time.Now().Before(deadline) {
		usage = acct.Usage(pub)
		if usage.Bytes >= int64(len(out)+len(in)) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	want := int64(len(out) + len(in))
	if usage.Bytes < want || usage.Bytes > want+64 {
		t.Fatalf("usage %d want %d", usage.Bytes, want)
	}
	if usage.PubKey != pub {
		t.Fatalf("usage pubkey %s", usage.PubKey)
	}
}

func TestQuotaStopsRelayAndLogsWithoutPayload(t *testing.T) {
	store := NewMemoryEntitlementStore()
	pub := testPub(t)
	grantPaid(t, store, pub, 150)
	acct := NewByteAccountant()
	var logBuf bytes.Buffer
	var logMu sync.Mutex
	logger := slog.New(slog.NewTextHandler(&lockedWriter{mu: &logMu, buf: &logBuf}, nil))
	srv := startTestRelay(t, Config{
		Entitlements:      store,
		Policy:            PolicyPaidOnly,
		Accountant:        acct,
		Logger:            logger,
		AllowPrivatePeers: true,
	})
	creds, err := IssueCredentials(srv.cfg.SharedSecret, pub, time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	client, _, _ := turnClient(t, srv, creds.Username, creds.Password)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	relayConn, err := client.AllocateWithContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relayConn.Close() }()

	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	if err := client.CreatePermission(peer.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	first := bytes.Repeat([]byte("Q"), 100)
	if _, err := relayConn.WriteTo(first, peer.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := peer.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(first) {
		t.Fatalf("first packet %d", n)
	}

	second := bytes.Repeat([]byte("Z"), 100)
	_, _ = relayConn.WriteTo(second, peer.LocalAddr())
	_ = peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, _, err = peer.ReadFrom(buf)
	if err == nil {
		t.Fatalf("quota did not stop relay, got %d bytes", n)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if acct.Usage(pub).QuotaHit {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !acct.Usage(pub).QuotaHit {
		t.Fatal("quota hit not recorded")
	}
	if acct.Usage(pub).Bytes > 150 {
		t.Fatalf("counted past quota: %d", acct.Usage(pub).Bytes)
	}

	logMu.Lock()
	logged := logBuf.String()
	logMu.Unlock()
	if !bytes.Contains([]byte(logged), []byte("relay quota exceeded")) {
		t.Fatalf("missing quota log: %s", logged)
	}
	if bytes.Contains([]byte(logged), second) || bytes.Contains([]byte(logged), first) {
		t.Fatal("quota log contained payload")
	}
}

func turnTCPClient(t *testing.T, srv *Server, username, password string) *turn.Client {
	t.Helper()
	if srv.TCPAddr() == nil {
		t.Fatal("tcp listen address missing")
	}
	conn, err := net.Dial("tcp", srv.TCPAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: srv.TCPAddr().String(),
		TURNServerAddr: srv.TCPAddr().String(),
		Conn:           turn.NewSTUNConn(conn),
		Username:       username,
		Password:       password,
		Realm:          srv.Realm(),
		LoggerFactory:  logging.NewDefaultLoggerFactory(),
	})
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := client.Listen(); err != nil {
		client.Close()
		_ = conn.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		client.Close()
		_ = conn.Close()
	})
	return client
}

func TestTCPRelayRoundTripByteAccounting(t *testing.T) {
	store := NewMemoryEntitlementStore()
	pub := testPub(t)
	grantPaid(t, store, pub, 0)
	acct := NewByteAccountant()
	srv := startTestRelay(t, Config{
		ListenTCP:         "127.0.0.1:0",
		Entitlements:      store,
		Policy:            PolicyPaidOnly,
		Accountant:        acct,
		AllowPrivatePeers: true,
	})
	creds, err := IssueCredentials(srv.cfg.SharedSecret, pub, time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	client := turnTCPClient(t, srv, creds.Username, creds.Password)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	allocation, err := client.AllocateTCPWithContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = allocation.Close() }()

	peerLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peerLn.Close() }()
	if err := client.CreatePermission(peerLn.Addr()); err != nil {
		t.Fatal(err)
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		_ = allocation.SetDeadline(time.Now().Add(3 * time.Second))
		conn, acceptErr := allocation.AcceptTCP()
		if acceptErr != nil {
			accepted <- nil
			return
		}
		accepted <- conn
	}()

	peer, err := net.Dial("tcp", allocation.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()

	var relayConn net.Conn
	select {
	case relayConn = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for TCP relay accept")
	}
	if relayConn == nil {
		t.Fatal("tcp relay accept failed")
	}
	defer func() { _ = relayConn.Close() }()

	in := bytes.Repeat([]byte("I"), 90)
	out := bytes.Repeat([]byte("O"), 70)
	if _, err := peer.Write(in); err != nil {
		t.Fatal(err)
	}
	_ = relayConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotIn := make([]byte, len(in))
	if _, err := io.ReadFull(relayConn, gotIn); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotIn, in) {
		t.Fatal("tcp relay inbound payload mismatch")
	}
	if _, err := relayConn.Write(out); err != nil {
		t.Fatal(err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotOut := make([]byte, len(out))
	if _, err := io.ReadFull(peer, gotOut); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotOut, out) {
		t.Fatal("tcp relay outbound payload mismatch")
	}

	deadline := time.Now().Add(2 * time.Second)
	var usage Usage
	want := int64(len(in) + len(out))
	for time.Now().Before(deadline) {
		usage = acct.Usage(pub)
		if usage.Bytes >= want {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if usage.Bytes < want || usage.Bytes > want+64 {
		t.Fatalf("tcp usage %d want %d", usage.Bytes, want)
	}
}

func TestTCPRelayQuotaStopsForwarding(t *testing.T) {
	store := NewMemoryEntitlementStore()
	pub := testPub(t)
	grantPaid(t, store, pub, 150)
	acct := NewByteAccountant()
	srv := startTestRelay(t, Config{
		ListenTCP:         "127.0.0.1:0",
		Entitlements:      store,
		Policy:            PolicyPaidOnly,
		Accountant:        acct,
		AllowPrivatePeers: true,
	})
	creds, err := IssueCredentials(srv.cfg.SharedSecret, pub, time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	client := turnTCPClient(t, srv, creds.Username, creds.Password)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	allocation, err := client.AllocateTCPWithContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = allocation.Close() }()

	peerLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peerLn.Close() }()
	if err := client.CreatePermission(peerLn.Addr()); err != nil {
		t.Fatal(err)
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		_ = allocation.SetDeadline(time.Now().Add(3 * time.Second))
		conn, acceptErr := allocation.AcceptTCP()
		if acceptErr != nil {
			accepted <- nil
			return
		}
		accepted <- conn
	}()

	peer, err := net.Dial("tcp", allocation.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()

	var relayConn net.Conn
	select {
	case relayConn = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for TCP relay accept")
	}
	if relayConn == nil {
		t.Fatal("tcp relay accept failed")
	}
	defer func() { _ = relayConn.Close() }()

	first := bytes.Repeat([]byte("Q"), 100)
	if _, err := peer.Write(first); err != nil {
		t.Fatal(err)
	}
	_ = relayConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(first))
	if _, err := io.ReadFull(relayConn, got); err != nil {
		t.Fatal(err)
	}

	second := bytes.Repeat([]byte("Z"), 100)
	if _, err := peer.Write(second); err != nil {
		t.Fatal(err)
	}
	_ = relayConn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	buf := make([]byte, len(second))
	n, err := relayConn.Read(buf)
	if err == nil && n > 0 {
		t.Fatalf("tcp quota did not stop relay, got %d bytes", n)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if acct.Usage(pub).QuotaHit {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !acct.Usage(pub).QuotaHit {
		t.Fatal("tcp quota hit not recorded")
	}
	if acct.Usage(pub).Bytes > 150 {
		t.Fatalf("tcp counted past quota: %d", acct.Usage(pub).Bytes)
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	srv := startTestRelay(t, Config{Policy: PolicyOpen})
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCreatePermissionRefusesLoopbackPeer(t *testing.T) {
	store := NewMemoryEntitlementStore()
	pub := testPub(t)
	grantPaid(t, store, pub, 0)
	srv := startTestRelay(t, Config{Entitlements: store, Policy: PolicyPaidOnly})
	creds, err := IssueCredentials(srv.cfg.SharedSecret, pub, time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	client, _, _ := turnClient(t, srv, creds.Username, creds.Password)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	relayConn, err := client.AllocateWithContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relayConn.Close() }()

	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()

	if err := client.CreatePermission(peer.LocalAddr()); err == nil {
		t.Fatal("CreatePermission to 127.0.0.1 succeeded")
	}

	payload := []byte("loopback-peer")
	_, _ = relayConn.WriteTo(payload, peer.LocalAddr())
	_ = peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 1500)
	n, _, err := peer.ReadFrom(buf)
	if err == nil {
		t.Fatalf("loopback listener received %d bytes", n)
	}

	publicPeer := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 3478}
	if err := client.CreatePermission(publicPeer); err != nil {
		t.Fatalf("public-looking peer refused: %v", err)
	}
}

func TestCreatePermissionRefusesRelayPublicIP(t *testing.T) {
	store := NewMemoryEntitlementStore()
	pub := testPub(t)
	grantPaid(t, store, pub, 0)
	srv := startTestRelay(t, Config{
		Entitlements: store,
		Policy:       PolicyPaidOnly,
		PublicIP:     net.ParseIP("203.0.113.10"),
	})
	creds, err := IssueCredentials(srv.cfg.SharedSecret, pub, time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	client, _, _ := turnClient(t, srv, creds.Username, creds.Password)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	relayConn, err := client.AllocateWithContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relayConn.Close() }()

	self := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 3478}
	if err := client.CreatePermission(self); err == nil {
		t.Fatal("CreatePermission to relay PublicIP succeeded")
	}
	other := &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 3478}
	if err := client.CreatePermission(other); err != nil {
		t.Fatalf("unrelated public-looking peer refused: %v", err)
	}
}

func TestCreatePermissionAllowsLoopbackWhenOptedIn(t *testing.T) {
	store := NewMemoryEntitlementStore()
	pub := testPub(t)
	grantPaid(t, store, pub, 0)
	srv := startTestRelay(t, Config{Entitlements: store, Policy: PolicyPaidOnly, AllowPrivatePeers: true})
	creds, err := IssueCredentials(srv.cfg.SharedSecret, pub, time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	client, _, _ := turnClient(t, srv, creds.Username, creds.Password)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	relayConn, err := client.AllocateWithContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relayConn.Close() }()

	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	if err := client.CreatePermission(peer.LocalAddr()); err != nil {
		t.Fatalf("opt-in loopback permission: %v", err)
	}
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
