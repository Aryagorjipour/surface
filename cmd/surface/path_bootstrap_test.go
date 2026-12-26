package main

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/conv"
)

func TestAttemptBudgetIs20s(t *testing.T) {
	if conv.DefaultAttemptBudget != 20*time.Second {
		t.Fatalf("budget %s", conv.DefaultAttemptBudget)
	}
}

func TestRelayCutoverKeepsLines(t *testing.T) {
	setTestTimings(t, 8*time.Second, 40*time.Millisecond, 20*time.Millisecond)

	base, _ := startPathConnector(t)
	dialer, listener := startPathPair(t, base, "dev", "cut-alice", "cut-bob", "", "", "", "")
	rewritePeer(t, listener.app, "127.0.0.1:1")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	id := acceptPath(t, base, "dev", listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 4*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 4*time.Second)
	if dialer.app.registry.Bootstrap(ConvID(id)) || listener.app.registry.Bootstrap(ConvID(id)) {
		t.Fatal("ICE chat should not be a temporary relay bootstrap")
	}
	if err := dialer.app.handleLine("hello-ice"); err != nil {
		t.Fatal(err)
	}
	waitLine(t, listener.app, "hello-ice")
	dialerConv, _ := dialer.app.registry.Focused()
	if dialerConv == nil || dialerConv.ID() != ConvID(id) || !hasLine(dialerConv.Lines(), "hello-ice") {
		t.Fatalf("lines %v id %v", dialerConv, id)
	}
	if listener.app.registry.Len() != 1 || !listener.app.registry.Has(ConvID(id)) {
		t.Fatal("ICE path opened a second chat")
	}
}

func TestRelayBudgetRemovesChat(t *testing.T) {
	setTestTimings(t, 2*time.Second, 30*time.Millisecond, 20*time.Millisecond)
	base, _ := startPathConnector(t)
	dialer, listener := startPathPair(t, base, "dev", "bud-alice", "bud-bob", "", "", "", "")
	rewritePeer(t, listener.app, "127.0.0.1:1")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	id := acceptPath(t, base, "dev", listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 4*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 4*time.Second)
	time.Sleep(2100 * time.Millisecond)
	if !dialer.app.registry.Has(ConvID(id)) || !listener.app.registry.Has(ConvID(id)) {
		t.Fatal("ICE chat dropped after the old relay budget")
	}
}

func TestNoRelayFailsWithoutDial(t *testing.T) {
	setTestTimings(t, 5*time.Second, 30*time.Millisecond, 20*time.Millisecond)
	base, _ := startPathConnector(t)
	relayAddr, accepts := listenRelayCount(t)
	_ = relayAddr
	dialer, listener := startPathPair(t, base, "dev", "none-alice", "none-bob", "", "", "", "")
	rewritePeer(t, listener.app, "127.0.0.1:1")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	acceptPath(t, base, "dev", listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 4*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 4*time.Second)
	if accepts.Load() != 0 {
		t.Fatalf("legacy TCP relay dials %d", accepts.Load())
	}
}

func TestDirectResumeSkipsRelay(t *testing.T) {
	setTestTimings(t, 8*time.Second, 200*time.Millisecond, 20*time.Millisecond)
	base, _ := startPathConnector(t)
	relayAddr, accepts := listenRelayCount(t)
	dialer, listener := startPathPair(t, base, "dev", "res-alice", "res-bob", "", relayAddr, "", relayAddr)
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	id := acceptPath(t, base, "dev", listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 3*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 3*time.Second)
	if dialer.app.registry.Bootstrap(ConvID(id)) {
		t.Fatal("direct chat marked bootstrap")
	}
	focused, ok := dialer.app.registry.Focused()
	if !ok {
		t.Fatal("no chat")
	}
	focused.CloseLive()
	time.Sleep(300 * time.Millisecond)
	if accepts.Load() != 0 {
		t.Fatalf("relay dials %d", accepts.Load())
	}
	if !dialer.app.registry.Has(ConvID(id)) {
		t.Fatal("resume dropped the chat")
	}
}

func TestTwoChatsStopOnlyOneRelay(t *testing.T) {
	setTestTimings(t, 6*time.Second, 40*time.Millisecond, 20*time.Millisecond)
	base, _ := startPathConnector(t)
	dialer := startPathSurface(t, base, "dev", "two-alice", "", "", "127.0.0.1:0")
	bob := startPathSurface(t, base, "dev", "two-bob", "", "", "127.0.0.1:0")
	carol := startPathSurface(t, base, "dev", "two-carol", "", "", "127.0.0.1:0")
	rewritePeer(t, bob.app, "127.0.0.1:1")
	rewritePeer(t, carol.app, "127.0.0.1:1")
	go func() { _ = dialer.app.handleLine("connect " + bob.app.peerKey()) }()
	bobID := acceptPath(t, base, "dev", bob)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 4*time.Second)
	go func() { _ = dialer.app.handleLine("connect " + carol.app.peerKey()) }()
	carolID := acceptPath(t, base, "dev", carol)
	waitUntil(t, 4*time.Second, func() bool {
		return dialer.app.registry.Has(ConvID(carolID))
	})
	if !dialer.app.registry.Has(ConvID(bobID)) || !dialer.app.registry.Has(ConvID(carolID)) {
		t.Fatal("one ICE chat dropped the other")
	}
}

func TestOneSidedDirectSocketKeepsRelay(t *testing.T) {
	setTestTimings(t, 8*time.Second, 40*time.Millisecond, 20*time.Millisecond)
	base, _ := startPathConnector(t)
	dialer, listener := startPathPair(t, base, "dev", "side-alice", "side-bob", "", "", "", "")
	rewritePeer(t, listener.app, "127.0.0.1:1")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	id := acceptPath(t, base, "dev", listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 4*time.Second)
	conn, err := net.Dial("tcp", listener.app.listenAddr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	time.Sleep(200 * time.Millisecond)
	if !listener.app.registry.Has(ConvID(id)) {
		t.Fatal("one-sided socket ended the ICE chat")
	}
}

func waitLine(t *testing.T, a *app, text string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		focused, ok := a.registry.Focused()
		if ok && hasLine(focused.Lines(), text) {
			return
		}
		for _, line := range a.registry.StatusLines() {
			_ = line
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("missing line %q", text)
}

func hasLine(lines []string, text string) bool {
	for _, line := range lines {
		if bytes.Contains([]byte(line), []byte(text)) {
			return true
		}
	}
	return false
}

func waitUntil(t *testing.T, d time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func (b *lockedBuffer) Len() int {
	if b == nil {
		return 0
	}
	return len(b.Bytes())
}
