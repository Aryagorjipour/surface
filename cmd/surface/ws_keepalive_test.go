package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/internal/transportadapters"
	"github.com/coder/websocket"
)

func shortenWSHandshakeBudget(t *testing.T, budget time.Duration) {
	t.Helper()
	prev := testWSHandshakeBudget.Load()
	testWSHandshakeBudget.Store(int64(budget))
	t.Cleanup(func() { testWSHandshakeBudget.Store(prev) })
}

func TestWSHandshakeBudgetConstant(t *testing.T) {
	if wsHandshakeBudget != 15*time.Second {
		t.Fatalf("handshake budget %s", wsHandshakeBudget)
	}
}

func TestWSSilentPeerClosedByHandshakeBudget(t *testing.T) {
	shortenWSHandshakeBudget(t, 200*time.Millisecond)
	a := startWSListen(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws://"+a.listenAddr.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.CloseNow() }()

	start := time.Now()
	_, _, err = conn.Read(ctx)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("silent upgraded peer stayed open")
	}
	if elapsed > time.Second {
		t.Fatalf("silent upgraded peer closed too late: %s", elapsed)
	}
}

func TestWSLiveChatIdleSurvivesKeepalive(t *testing.T) {
	restore := transportadapters.SetTestWSTimings(50*time.Millisecond, 40*time.Millisecond, 0)
	t.Cleanup(restore)

	base, handlers := startPathConnector(t)
	punchAddr, _ := startPathPunch(t, handlers)
	const token = "dev"
	dialer, listener := startPathPair(t, base, token, "ws-idle-alice", "ws-idle-bob", punchAddr, "", punchAddr, "")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	acceptPath(t, base, token, listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 2*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 2*time.Second)
	assertPathConnected(t, dialer.buf, listener.buf)

	time.Sleep(3 * 50 * time.Millisecond)

	stdout := exchangePath(t, dialer.app, listener.app)
	if !strings.Contains(stdout, "peer: surface-round-trip") {
		t.Fatalf("idle chat stdout %q", stdout)
	}
}

func TestWSDirectListenerChatSurvivesHandshakeBudget(t *testing.T) {
	shortenWSHandshakeBudget(t, 150*time.Millisecond)
	restore := transportadapters.SetTestWSTimings(40*time.Millisecond, 40*time.Millisecond, 0)
	t.Cleanup(restore)

	base, _ := startPathConnector(t)
	const token = "dev"
	dialer, listener := startPathPair(t, base, token, "ws-direct-alice", "ws-direct-bob", "", "", "", "")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	acceptPath(t, base, token, listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 2*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 2*time.Second)
	assertPathConnected(t, dialer.buf, listener.buf)
	if dialer.app.registry.Bootstrap(ConvID(acceptID(t, listener))) {
		t.Fatal("direct chat used a bootstrap carrier")
	}

	time.Sleep(200 * time.Millisecond)

	if err := dialer.app.handleLine("from-dialer"); err != nil {
		t.Fatal(err)
	}
	waitLine(t, listener.app, "from-dialer")
	if err := listener.app.handleLine("from-listener"); err != nil {
		t.Fatal(err)
	}
	waitLine(t, dialer.app, "from-listener")
}

func acceptID(t *testing.T, listener *pathApp) string {
	t.Helper()
	if listener.lastID == "" {
		t.Fatal("missing request id")
	}
	return listener.lastID
}
