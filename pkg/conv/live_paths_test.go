package conv

import (
	"context"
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
	alice, bob, aliceID, bobID := testIdentities(t)
	const requestID = "req-junk-bad"
	aliceKey, bobKey := handshakePair(t, alice, bob, requestID)
	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	t.Cleanup(cancel)

	go func() {
		for {
			if _, err := right.Read(ctx); err != nil {
				return
			}
			_ = right.Write(ctx, []byte{0x02, session.WireVersionV3, 0x01, 0x02})
		}
	}()

	n := testNode(t)
	bindIDs(n, aliceID, bobID)
	ok, hard := n.udpDialWire(ctx, left, bobID, requestID, aliceID, bobID, aliceKey, true)
	if ok || !hard {
		t.Fatalf("bad v3 replies ok=%v hard=%v", ok, hard)
	}
	_ = bobKey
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
