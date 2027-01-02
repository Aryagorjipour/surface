package conv

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
)

func TestUDPJunkThenValidV3ReplySucceeds(t *testing.T) {
	alice, bob, aliceID, bobID := testIdentities(t)
	const requestID = "req-junk-ok"
	aliceKey, bobKey := handshakePair(t, alice, bob, requestID)
	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)

	go func() {
		msg, err := right.Read(ctx)
		if err != nil {
			return
		}
		_ = right.Write(ctx, []byte{0x02, session.WireVersionV3, 0x00})
		reply, _, err := session.AcceptOffer(msg, requestID, aliceID, bobID, aliceID, bobID, bobKey, false)
		if err != nil {
			return
		}
		_ = right.Write(ctx, reply)
	}()

	n := testNode(t)
	bindIDs(n, aliceID, bobID)
	if !n.udpDialWireOK(ctx, left, requestID, aliceID, bobID, aliceKey) {
		t.Fatal("junk then valid v3 reply did not finish")
	}
}

func TestUDPOnlyBadV3RepliesDoNotFallback(t *testing.T) {
	ok, hard, wires := runUDPBadV3Attempt(t, "req-junk-bad", false)
	if ok || !hard {
		t.Fatalf("bad v3 replies ok=%v hard=%v", ok, hard)
	}
	assertOnlyV3Offers(t, wires)
}

func TestUDPBadV3ReplyAfterSlowPeerStillHardFails(t *testing.T) {
	ok, hard, wires := runUDPBadV3Attempt(t, "req-junk-bad-slow", true)
	if ok || !hard {
		t.Fatalf("bad v3 replies ok=%v hard=%v", ok, hard)
	}
	assertOnlyV3Offers(t, wires)
}

func runUDPBadV3Attempt(t *testing.T, requestID string, delayFirstReply bool) (bool, bool, []byte) {
	t.Helper()
	alice, bob, aliceID, bobID := testIdentities(t)
	aliceKey, _ := handshakePair(t, alice, bob, requestID)
	n := testNode(t)
	bindIDs(n, aliceID, bobID)

	ok, hard, wires := runUDPBadV3Wire(t, n, requestID, aliceID, bobID, aliceKey, delayFirstReply)
	keep, dialWires := runUDPBadV3Dial(t, n, requestID+"-dial", aliceID, bobID, aliceKey, delayFirstReply)
	if !keep {
		t.Fatal("bad v3 replies fell through instead of a hard failure")
	}
	assertOnlyV3Offers(t, dialWires)
	return ok, hard, wires
}

func runUDPBadV3Wire(t *testing.T, n *Node, requestID, aliceID, bobID string, aliceKey session.HandshakeKey, delayFirstReply bool) (bool, bool, []byte) {
	t.Helper()
	left, ctx, cancel, processed, release, offered := startBadV3Harness(t, delayFirstReply)
	logged := &wireLog{Transport: left}
	done := make(chan udpWireResult, 1)
	go func() {
		ok, hard := n.udpDialWire(ctx, logged, bobID, requestID, aliceID, bobID, aliceKey, true)
		done <- udpWireResult{ok: ok, hard: hard}
	}()
	waitForBadV3Processed(t, delayFirstReply, offered, release, processed, done, cancel)
	got := <-done
	return got.ok, got.hard, logged.versions()
}

func runUDPBadV3Dial(t *testing.T, n *Node, requestID, aliceID, bobID string, aliceKey session.HandshakeKey, delayFirstReply bool) (bool, []byte) {
	t.Helper()
	left, ctx, cancel, processed, release, offered := startBadV3Harness(t, delayFirstReply)
	logged := &wireLog{Transport: left}
	done := make(chan udpWireResult, 1)
	go func() {
		keep := n.udpDial(ctx, logged, bobID, requestID, aliceID, bobID, aliceKey)
		done <- udpWireResult{ok: keep}
	}()
	waitForBadV3Processed(t, delayFirstReply, offered, release, processed, done, cancel)
	got := <-done
	return got.ok, logged.versions()
}

func startBadV3Harness(t *testing.T, delayFirstReply bool) (transport.Transport, context.Context, context.CancelFunc, <-chan struct{}, chan struct{}, <-chan struct{}) {
	t.Helper()
	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)

	processed := make(chan struct{})
	release := make(chan struct{})
	offered := make(chan struct{})
	go replyUntilBadV3Processed(ctx, right, delayFirstReply, offered, release, processed)
	return left, ctx, cancel, processed, release, offered
}

func waitForBadV3Processed(t *testing.T, delayFirstReply bool, offered <-chan struct{}, release chan struct{}, processed <-chan struct{}, done <-chan udpWireResult, cancel context.CancelFunc) {
	t.Helper()
	if delayFirstReply {
		select {
		case <-offered:
			close(release)
		case got := <-done:
			t.Fatalf("udp dial finished before the offer ok=%v hard=%v", got.ok, got.hard)
		}
	}
	select {
	case <-processed:
		cancel()
	case got := <-done:
		t.Fatalf("udp dial finished before a bad v3 reply was processed ok=%v hard=%v", got.ok, got.hard)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a processed bad v3 reply")
	}
}

func replyUntilBadV3Processed(ctx context.Context, right transport.Transport, delayFirstReply bool, offered chan struct{}, release <-chan struct{}, processed chan struct{}) {
	offers := 0
	var once sync.Once
	for {
		if _, err := right.Read(ctx); err != nil {
			return
		}
		offers++
		if offers == 1 {
			close(offered)
			if delayFirstReply {
				select {
				case <-release:
				case <-ctx.Done():
					return
				}
			}
		}
		if err := right.Write(ctx, []byte{0x02, session.WireVersionV3, 0x01, 0x02}); err != nil {
			return
		}
		if offers == 2 {
			once.Do(func() { close(processed) })
		}
	}
}

func assertOnlyV3Offers(t *testing.T, wires []byte) {
	t.Helper()
	if len(wires) == 0 {
		t.Fatal("no UDP offers were written")
	}
	for _, wire := range wires {
		if wire != session.WireVersionV3 {
			t.Fatalf("bad v3 replies fell back to wire %d", wire)
		}
	}
}

type udpWireResult struct {
	ok   bool
	hard bool
}

type wireLog struct {
	transport.Transport
	mu    sync.Mutex
	wires []byte
}

func (w *wireLog) Write(ctx context.Context, frame []byte) error {
	if len(frame) >= 2 {
		w.mu.Lock()
		w.wires = append(w.wires, frame[1])
		w.mu.Unlock()
	}
	return w.Transport.Write(ctx, frame)
}

func (w *wireLog) versions() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.wires...)
}

func TestHandshakePathsObserveSession(t *testing.T) {
	cases := []struct {
		name string
		run  func(t *testing.T, n *Node, aliceID, bobID string, aliceKey, bobKey session.HandshakeKey)
	}{
		{name: "direct-dialer", run: runDirectDialer},
		{name: "direct-listener", run: runDirectListener},
		{name: "ice-dialer", run: runStreamDialer},
		{name: "ice-listener", run: runAcceptListener},
		{name: "relay-dialer", run: runStreamDialer},
		{name: "relay-listener", run: runAcceptListener},
		{name: "udp-dialer", run: runUDPDialer},
		{name: "udp-listener", run: runAcceptListener},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			alice, bob, aliceID, bobID := testIdentities(t)
			aliceKey, bobKey := handshakePair(t, alice, bob, "req-"+tc.name)
			var notices []string
			n := testNode(t)
			bindIDs(n, aliceID, bobID)
			n.gate.SetLivePolicy(LivePolicy{
				RecordV3: func(string) {},
				Say:      func(text string) { notices = append(notices, text) },
			})
			tc.run(t, n, aliceID, bobID, aliceKey, bobKey)
			if len(notices) != 0 {
				t.Fatalf("hybrid path showed %v", notices)
			}
		})
	}
}

func TestClassicalNoticeOncePerPeer(t *testing.T) {
	alice, bob, aliceID, bobID := testIdentities(t)
	aliceKey, bobKey := handshakePair(t, alice, bob, "req-notice")
	var notices []string
	n := testNode(t)
	bindIDs(n, aliceID, bobID)
	n.gate.SetLivePolicy(LivePolicy{Say: func(text string) { notices = append(notices, text) }})
	runDirectV2(t, n, aliceID, bobID, aliceKey, bobKey)
	runDirectV2(t, n, aliceID, bobID, aliceKey, bobKey)
	if len(notices) != 1 || notices[0] != session.ClassicalFallbackNotice {
		t.Fatalf("notices %v", notices)
	}
}

func testNode(t *testing.T) *Node {
	t.Helper()
	return New(Config{MaxChats: 4})
}

func bindIDs(n *Node, callerID, targetID string) {
	n.cfg.HandshakeIDs = func(string) (string, string) { return callerID, targetID }
}

func (n *Node) udpDialWireOK(ctx context.Context, link transport.Transport, id, caller, target string, proof session.HandshakeKey) bool {
	ok, _ := n.udpDialWire(ctx, link, target, id, caller, target, proof, true)
	return ok
}

func runDirectDialer(t *testing.T, n *Node, aliceID, bobID string, aliceKey, bobKey session.HandshakeKey) {
	t.Helper()
	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	n.gate.Remember("req-direct-dialer", aliceID, bobID, aliceID, bobID, bobKey)
	go func() {
		_, _ = n.gate.Take(ctx, right, time.Now(), time.Time{}, nil)
	}()
	sess, err := n.gate.DialAdmitted(ctx, left, "req-direct-dialer", aliceID, bobID, aliceID, bobID, aliceKey)
	if err != nil || !session.Hybrid(sess) {
		t.Fatalf("direct dialer %v", err)
	}
	n.noteLiveSession(sess, bobID)
}

func runDirectListener(t *testing.T, n *Node, aliceID, bobID string, aliceKey, bobKey session.HandshakeKey) {
	t.Helper()
	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	n.gate.Remember("req-direct-listener", aliceID, bobID, aliceID, bobID, bobKey)
	errCh := make(chan error, 1)
	go func() {
		_, err := n.gate.Take(ctx, right, time.Now(), time.Time{}, nil)
		errCh <- err
	}()
	if _, err := n.gate.DialAdmitted(ctx, left, "req-direct-listener", aliceID, bobID, aliceID, bobID, aliceKey); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if !session.Hybrid(n.gate.Session("req-direct-listener")) {
		t.Fatal("direct listener session is not hybrid")
	}
}

func runStreamDialer(t *testing.T, n *Node, aliceID, bobID string, aliceKey, bobKey session.HandshakeKey) {
	t.Helper()
	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	go func() {
		msg, err := right.Read(ctx)
		if err != nil {
			return
		}
		reply, _, err := session.AcceptOffer(msg, requestIDOf(t), aliceID, bobID, aliceID, bobID, bobKey, false)
		if err != nil {
			return
		}
		_ = right.Write(ctx, reply)
	}()
	sess, err := n.streamHandshake(ctx, left, requestIDOf(t), aliceID, bobID, aliceID, bobID, aliceKey, true)
	if err != nil || !session.Hybrid(sess) {
		t.Fatalf("stream dialer %v", err)
	}
}

func runAcceptListener(t *testing.T, n *Node, aliceID, bobID string, aliceKey, bobKey session.HandshakeKey) {
	t.Helper()
	offer, _, err := session.Offer(requestIDOf(t), aliceID, bobID, aliceID, bobID, aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	_, sess, err := n.acceptDirect(offer, requestIDOf(t), aliceID, bobID, bobKey)
	if err != nil || !session.Hybrid(sess) {
		t.Fatalf("listener %v", err)
	}
}

func runUDPDialer(t *testing.T, n *Node, aliceID, bobID string, aliceKey, bobKey session.HandshakeKey) {
	t.Helper()
	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	go func() {
		msg, err := right.Read(ctx)
		if err != nil {
			return
		}
		reply, _, err := session.AcceptOffer(msg, requestIDOf(t), aliceID, bobID, aliceID, bobID, bobKey, false)
		if err != nil {
			return
		}
		_ = right.Write(ctx, reply)
	}()
	if !n.udpDialWireOK(ctx, left, requestIDOf(t), aliceID, bobID, aliceKey) {
		t.Fatal("udp dialer failed")
	}
}

func runDirectV2(t *testing.T, n *Node, aliceID, bobID string, aliceKey, bobKey session.HandshakeKey) {
	t.Helper()
	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	go func() {
		msg, err := right.Read(ctx)
		if err != nil {
			return
		}
		reply, _, err := session.AcceptOffer(msg, "req-notice", aliceID, bobID, aliceID, bobID, bobKey, false)
		if err != nil {
			return
		}
		_ = right.Write(ctx, reply)
	}()
	sess, err := n.gate.DialAdmittedV2(ctx, left, "req-notice", aliceID, bobID, aliceID, bobID, aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	n.noteLiveSession(sess, bobID)
}

func requestIDOf(t *testing.T) string {
	t.Helper()
	return "req-" + t.Name()
}
