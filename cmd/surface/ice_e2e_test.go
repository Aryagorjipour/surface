package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/internal/connector"
	"github.com/Aryagorjipour/surface/internal/relay"
	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/Aryagorjipour/surface/pkg/session"
)

const iceE2ESecret = "ice-e2e-relay-secret"

func TestDirectICESessionChat(t *testing.T) {
	setTestTimings(t, 8*time.Second, 400*time.Millisecond, 20*time.Millisecond)
	base, _ := startPathConnector(t)
	dialer, listener := startPathPair(t, base, "dev", "ice-dir-alice", "ice-dir-bob", "", "", "", "")
	rewritePeer(t, listener.app, "127.0.0.1:1")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	acceptPath(t, base, "dev", listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 6*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 6*time.Second)
	assertPathConnected(t, dialer.buf, listener.buf)
	stdout := exchangePath(t, dialer.app, listener.app)
	if !bytes.Contains([]byte(stdout), []byte("peer: surface-round-trip")) {
		t.Fatalf("stdout %q", stdout)
	}
}

func TestStockTURNRelayOnlyWireV3Chat(t *testing.T) {
	setTestTimings(t, 12*time.Second, 400*time.Millisecond, 20*time.Millisecond)
	env := startICETURNEnv(t)
	dialer, listener := startPathPair(t, env.base, "dev", "ice-v3-alice", "ice-v3-bob", "", "", "", "")
	env.grantPaid(t, dialer.app.peerKey(), listener.app.peerKey())
	dialer.app.relayOnly = true
	listener.app.relayOnly = true
	rewritePeer(t, listener.app, "127.0.0.1:1")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	acceptPath(t, env.base, "dev", listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 10*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 10*time.Second)
	assertHybridChat(t, dialer.app, listener.app)
	if err := dialer.app.handleLine("v3-from-dialer"); err != nil {
		t.Fatal(err)
	}
	waitLine(t, listener.app, "v3-from-dialer")
	if err := listener.app.handleLine("v3-from-listener"); err != nil {
		t.Fatal(err)
	}
	waitLine(t, dialer.app, "v3-from-listener")
}

func assertHybridChat(t *testing.T, dialer, listener *app) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		left, leftOK := dialer.registry.Focused()
		right, rightOK := listener.registry.Focused()
		if leftOK && rightOK && left.Hybrid() && right.Hybrid() && left.LiveWire() == session.WireVersionV3 && right.LiveWire() == session.WireVersionV3 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("relay-only chat is not wire-v3")
}

func TestTURNRelayedICESessionChat(t *testing.T) {
	setTestTimings(t, 12*time.Second, 400*time.Millisecond, 20*time.Millisecond)
	env := startICETURNEnv(t)
	dialer, listener := startPathPair(t, env.base, "dev", "ice-turn-alice", "ice-turn-bob", "", "", "", "")
	env.grantPaid(t, dialer.app.peerKey(), listener.app.peerKey())
	dialer.app.relayOnly = true
	listener.app.relayOnly = true
	rewritePeer(t, listener.app, "127.0.0.1:1")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	acceptPath(t, env.base, "dev", listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 10*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 10*time.Second)
	assertPathConnected(t, dialer.buf, listener.buf)
	stdout := exchangePath(t, dialer.app, listener.app)
	if !bytes.Contains([]byte(stdout), []byte("peer: surface-round-trip")) {
		t.Fatalf("stdout %q", stdout)
	}
	if env.acct.Usage(dialer.app.peerKey()).Bytes < 1 && env.acct.Usage(listener.app.peerKey()).Bytes < 1 {
		t.Fatalf("accountant recorded no relayed bytes: %+v", env.acct.AllUsage())
	}
}

func TestTURNRelayHidesPlaintext(t *testing.T) {
	setTestTimings(t, 12*time.Second, 400*time.Millisecond, 20*time.Millisecond)
	env := startICETURNEnv(t)
	const dialerName = "DistinctiveRelayAliceName"
	const listenerName = "DistinctiveRelayBobName"
	const secret = "secret-chat-line-xyzzy-ice-plain"
	dialer, listener := startPathPair(t, env.base, "dev", dialerName, listenerName, "", "", "", "")
	env.grantPaid(t, dialer.app.peerKey(), listener.app.peerKey())
	dialer.app.relayOnly = true
	listener.app.relayOnly = true
	rewritePeer(t, listener.app, "127.0.0.1:1")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	id := acceptPath(t, env.base, "dev", listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 10*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 10*time.Second)
	if err := dialer.app.handleLine(secret); err != nil {
		t.Fatal(err)
	}
	waitLine(t, listener.app, secret)

	needles := [][]byte{
		[]byte(id),
		[]byte(dialerName),
		[]byte(listenerName),
		[]byte(dialer.app.peerKey()),
		[]byte(listener.app.peerKey()),
		[]byte(secret),
	}
	env.mu.Lock()
	captured := append([][]byte(nil), env.packets...)
	env.mu.Unlock()
	if len(captured) == 0 {
		t.Fatal("relay tap captured no packets")
	}
	payloads := 0
	for _, pkt := range captured {
		payload := relayedPayload(pkt)
		if len(payload) == 0 {
			continue
		}
		payloads++
		for _, needle := range needles {
			if bytes.Contains(payload, needle) {
				t.Fatalf("relayed payload contains %q", needle)
			}
		}
	}
	if payloads == 0 {
		t.Fatal("relay tap captured no relayed payloads")
	}
}

func TestICESignalingDefaultRateLimits(t *testing.T) {
	setTestTimings(t, 12*time.Second, 400*time.Millisecond, 250*time.Millisecond)
	setTestPendingPoll(t, time.Second)
	base, counts := startPathConnectorDefaultLimits(t)
	dialer, listener := startPathPair(t, base, "dev", "ice-limit-alice", "ice-limit-bob", "", "", "", "")
	rewritePeer(t, listener.app, "127.0.0.1:1")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	acceptPath(t, base, "dev", listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 10*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 10*time.Second)
	assertPathConnected(t, dialer.buf, listener.buf)
	stdout := exchangePath(t, dialer.app, listener.app)
	if !bytes.Contains([]byte(stdout), []byte("peer: surface-round-trip")) {
		t.Fatalf("stdout %q", stdout)
	}
	if n := counts.limited.Load(); n != 0 {
		t.Fatalf("connector returned 429 %d times", n)
	}
	if n := counts.ice.Load(); n == 0 || n > 40 {
		t.Fatalf("ICE signaling requests %d, want 1..40 under the default 60/60s limit", n)
	}
	if n := counts.total.Load(); n > 60 {
		t.Fatalf("connector requests %d exceed default 60/60s source allowance", n)
	}
}

func relayedPayload(pkt []byte) []byte {
	if len(pkt) < 4 {
		return nil
	}
	// ChannelData: 0b01xxxxxx
	if pkt[0] >= 0x40 && pkt[0] <= 0x7f {
		n := int(pkt[2])<<8 | int(pkt[3])
		if 4+n > len(pkt) {
			return pkt[4:]
		}
		return pkt[4 : 4+n]
	}
	return stunDataPayload(pkt)
}

func stunDataPayload(pkt []byte) []byte {
	if len(pkt) < 20 || pkt[0]&0xC0 != 0 {
		return nil
	}
	if pkt[4] != 0x21 || pkt[5] != 0x12 || pkt[6] != 0xA4 || pkt[7] != 0x42 {
		return nil
	}
	msgLen := int(pkt[2])<<8 | int(pkt[3])
	if 20+msgLen > len(pkt) {
		return nil
	}
	off := 20
	end := 20 + msgLen
	for off+4 <= end {
		typ := int(pkt[off])<<8 | int(pkt[off+1])
		n := int(pkt[off+2])<<8 | int(pkt[off+3])
		off += 4
		if off+n > end {
			return nil
		}
		if typ == 0x0013 {
			return append([]byte(nil), pkt[off:off+n]...)
		}
		off += n
		if pad := n % 4; pad != 0 {
			off += 4 - pad
		}
	}
	return nil
}

func TestUnentitledPeerDirectICE(t *testing.T) {
	setTestTimings(t, 8*time.Second, 400*time.Millisecond, 20*time.Millisecond)
	env := startICETURNEnv(t)
	dialer, listener := startPathPair(t, env.base, "dev", "ice-free-alice", "ice-free-bob", "", "", "", "")
	client, err := dialer.app.connector()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.RelayCredentials(context.Background()); !errors.Is(err, connectorclient.ErrRelayNotEntitled) {
		t.Fatalf("credentials %v", err)
	}
	rewritePeer(t, listener.app, "127.0.0.1:1")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	acceptPath(t, env.base, "dev", listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 6*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 6*time.Second)
	assertPathConnected(t, dialer.buf, listener.buf)
	stdout := exchangePath(t, dialer.app, listener.app)
	if !bytes.Contains([]byte(stdout), []byte("peer: surface-round-trip")) {
		t.Fatalf("stdout %q", stdout)
	}
	if env.acct.Usage(dialer.app.peerKey()).Bytes != 0 || env.acct.Usage(listener.app.peerKey()).Bytes != 0 {
		t.Fatalf("unentitled peers used the relay: %+v", env.acct.AllUsage())
	}
}

type iceTURNEnv struct {
	base    string
	acct    *relay.ByteAccountant
	ents    *relay.MemoryEntitlementStore
	mu      sync.Mutex
	packets [][]byte
}

func (e *iceTURNEnv) grantPaid(t *testing.T, keys ...string) {
	t.Helper()
	for _, key := range keys {
		if err := e.ents.Grant(context.Background(), relay.Entitlement{
			PubKey:        key,
			Plan:          relay.PlanPaid,
			Active:        true,
			ByteQuota:     10 << 20,
			EntitlementID: "ice-e2e",
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func startICETURNEnv(t *testing.T) *iceTURNEnv {
	t.Helper()
	ents := relay.NewMemoryEntitlementStore()
	acct := relay.NewByteAccountant()
	env := &iceTURNEnv{acct: acct, ents: ents}
	srv, err := relay.Listen(relay.Config{
		ListenAddr:        "127.0.0.1:0",
		PublicIP:          net.ParseIP("127.0.0.1"),
		Realm:             "surface",
		SharedSecret:      iceE2ESecret,
		Entitlements:      ents,
		Policy:            relay.PolicyPaidOnly,
		Accountant:        acct,
		AllowPrivatePeers: true,
		Logger:            slog.New(slog.DiscardHandler),
		PacketTap: func(p []byte) {
			env.mu.Lock()
			env.packets = append(env.packets, append([]byte(nil), p...))
			env.mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	dir := t.TempDir()
	key := bytes.Repeat([]byte("k"), 32)
	store, err := connector.Open(context.Background(), "file:"+filepath.Join(dir, "ice.db"), "", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	h := connector.NewHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	h.SetBearer("dev")
	cfg := connector.DefaultConfig()
	cfg.SourceAllowance = 100000
	cfg.KeyAllowance = 100000
	h.SetLimits(connector.NewLimits(cfg))
	h.SetRelay(connector.RelayIssuerConfig{
		Secret:       iceE2ESecret,
		Realm:        "surface",
		URLs:         []string{"turn:" + srv.Addr().String()},
		Policy:       relay.PolicyPaidOnly,
		Entitlements: ents,
	})
	mux := http.NewServeMux()
	h.Register(mux)
	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)
	env.base = httpSrv.URL
	return env
}
