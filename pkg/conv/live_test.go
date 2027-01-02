package conv

import (
	"context"
	"crypto/ecdh"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
)

func TestLiveV3NewToNewHybrid(t *testing.T) {
	alice, bob, aliceID, bobID := testIdentities(t)
	const requestID = "req-v3-live"
	aliceKey, bobKey := handshakePair(t, alice, bob, requestID)
	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })

	gate := NewGate(nil)
	gate.Remember(requestID, aliceID, bobID, aliceID, bobID, bobKey)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	errCh := make(chan error, 1)
	go func() {
		_, err := gate.Take(ctx, right, time.Now(), time.Time{}, nil)
		errCh <- err
	}()
	dialer, err := gate.DialAdmitted(ctx, left, requestID, aliceID, bobID, aliceID, bobID, aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	listener := gate.Session(requestID)
	if !session.Hybrid(dialer) || !session.Hybrid(listener) {
		t.Fatal("new-to-new session is not hybrid")
	}
}

func TestTamperedV3ReplyDoesNotRetryV2(t *testing.T) {
	alice, bob, aliceID, bobID := testIdentities(t)
	const requestID = "req-tamper"
	aliceKey, bobKey := handshakePair(t, alice, bob, requestID)
	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	go func() {
		msg, err := right.Read(ctx)
		if err != nil {
			return
		}
		reply, _, err := session.AcceptOffer(msg, requestID, aliceID, bobID, aliceID, bobID, bobKey, false)
		if err != nil {
			return
		}
		reply[len(reply)-1] ^= 0xff
		_ = right.Write(ctx, reply)
	}()

	gate := NewGate(nil)
	_, err := gate.DialAdmitted(ctx, left, requestID, aliceID, bobID, aliceID, bobID, aliceKey)
	if !errors.Is(err, session.ErrV3Handshake) {
		t.Fatalf("tampered reply err %v", err)
	}
}

func TestCloseBeforeV3ReplyNeedsFallback(t *testing.T) {
	alice, bob, aliceID, bobID := testIdentities(t)
	const requestID = "req-close"
	aliceKey, _ := handshakePair(t, alice, bob, requestID)
	left, right := transport.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	go func() {
		_, _ = right.Read(ctx)
		_ = right.Close()
	}()
	gate := NewGate(nil)
	_, err := gate.DialAdmitted(ctx, left, requestID, aliceID, bobID, aliceID, bobID, aliceKey)
	if !errors.Is(err, session.ErrNeedV2Fallback) {
		t.Fatalf("close before reply err %v", err)
	}
	_ = left.Close()
}

func TestTimeoutBeforeV3ReplyRetriesV2(t *testing.T) {
	alice, bob, aliceID, bobID := testIdentities(t)
	const requestID = "req-timeout"
	aliceKey, bobKey := handshakePair(t, alice, bob, requestID)

	var mu sync.Mutex
	dials := 0
	gate := NewGate(nil)
	gate.Remember(requestID, aliceID, bobID, aliceID, bobID, bobKey)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)

	dial := func(ctx context.Context) (transport.Transport, error) {
		mu.Lock()
		dials++
		n := dials
		mu.Unlock()
		left, right := transport.Pipe()
		go func() {
			msg, err := right.Read(ctx)
			if err != nil {
				_ = right.Close()
				return
			}
			if n == 1 {
				_ = right.Close()
				return
			}
			reply, sess, err := session.AcceptOffer(msg, requestID, aliceID, bobID, aliceID, bobID, bobKey, false)
			if err != nil {
				_ = right.Close()
				return
			}
			_ = sess
			_ = right.Write(ctx, reply)
		}()
		return left, nil
	}
	conn, sess, err := gate.DialLive(ctx, dial, requestID, aliceID, bobID, aliceID, bobID, aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if session.Hybrid(sess) {
		t.Fatal("fallback session stayed hybrid")
	}
	if dials != 2 {
		t.Fatalf("dials %d", dials)
	}
}

func TestKnownV3RefusesV2(t *testing.T) {
	alice, bob, aliceID, bobID := testIdentities(t)
	const requestID = "req-known"
	aliceKey, bobKey := handshakePair(t, alice, bob, requestID)
	known := map[string]bool{bobID: true, aliceID: true}
	gate := NewGate(nil)
	gate.SetLivePolicy(LivePolicy{KnownV3: func(id string) bool { return known[id] }})

	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	go func() {
		_, _ = right.Read(ctx)
		_ = right.Close()
	}()
	_, _, err := gate.DialLive(ctx, func(context.Context) (transport.Transport, error) { return left, nil }, requestID, aliceID, bobID, aliceID, bobID, aliceKey)
	if !errors.Is(err, session.ErrClassicalRefused) {
		t.Fatalf("known-v3 dialer err %v", err)
	}

	offer, _, err := session.OfferV2(requestID, aliceID, bobID, aliceID, bobID, bobKey)
	if err != nil {
		t.Fatal(err)
	}
	left2, right2 := transport.Pipe()
	t.Cleanup(func() { _ = left2.Close(); _ = right2.Close() })
	go func() { _ = left2.Write(ctx, offer) }()
	gate.Remember(requestID, aliceID, bobID, aliceID, bobID, bobKey)
	_, err = gate.Take(ctx, right2, time.Now(), time.Time{}, nil)
	if !errors.Is(err, session.ErrClassicalRefused) {
		t.Fatalf("known-v3 listener err %v", err)
	}
}

func TestStrictPQOnlyRefusesV2(t *testing.T) {
	alice, bob, aliceID, bobID := testIdentities(t)
	const requestID = "req-strict"
	aliceKey, bobKey := handshakePair(t, alice, bob, requestID)
	gate := NewGate(nil)
	gate.SetLivePolicy(LivePolicy{PQOnly: true})

	left, right := transport.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	go func() {
		_, _ = right.Read(ctx)
		_ = right.Close()
	}()
	_, _, err := gate.DialLive(ctx, func(context.Context) (transport.Transport, error) { return left, nil }, requestID, aliceID, bobID, aliceID, bobID, aliceKey)
	if !errors.Is(err, session.ErrClassicalRefused) {
		t.Fatalf("strict dialer err %v", err)
	}

	offer, _, err := session.OfferV2(requestID, aliceID, bobID, aliceID, bobID, bobKey)
	if err != nil {
		t.Fatal(err)
	}
	left2, right2 := transport.Pipe()
	t.Cleanup(func() { _ = left2.Close(); _ = right2.Close() })
	go func() { _ = left2.Write(ctx, offer) }()
	gate.Remember(requestID, aliceID, bobID, aliceID, bobID, bobKey)
	_, err = gate.Take(ctx, right2, time.Now(), time.Time{}, nil)
	if !errors.Is(err, session.ErrClassicalRefused) {
		t.Fatalf("strict listener err %v", err)
	}
}

func TestInteropOldDialerNewListener(t *testing.T) {
	alice, bob, aliceID, bobID := testIdentities(t)
	const requestID = "req-old-dialer"
	aliceKey, bobKey := handshakePair(t, alice, bob, requestID)
	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	gate := NewGate(nil)
	gate.Remember(requestID, aliceID, bobID, aliceID, bobID, bobKey)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	errCh := make(chan error, 1)
	go func() {
		_, err := gate.Take(ctx, right, time.Now(), time.Time{}, nil)
		errCh <- err
	}()
	sess, err := gate.DialAdmittedV2(ctx, left, requestID, aliceID, bobID, aliceID, bobID, aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if session.Hybrid(sess) {
		t.Fatal("old dialer produced a hybrid session")
	}
}

func TestV2ReplyToV3OfferIsHardRefuse(t *testing.T) {
	alice, bob, aliceID, bobID := testIdentities(t)
	const requestID = "req-v2-reply"
	aliceKey, bobKey := handshakePair(t, alice, bob, requestID)
	left, right := transport.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	go func() {
		if _, err := right.Read(ctx); err != nil {
			return
		}
		v2offer, _, err := session.OfferV2(requestID, aliceID, bobID, aliceID, bobID, bobKey)
		if err != nil {
			return
		}
		v2reply, _, err := session.AcceptOffer(v2offer, requestID, aliceID, bobID, aliceID, bobID, bobKey, false)
		if err != nil {
			return
		}
		_ = right.Write(ctx, v2reply)
	}()
	gate := NewGate(nil)
	_, err := gate.DialAdmitted(ctx, left, requestID, aliceID, bobID, aliceID, bobID, aliceKey)
	if !errors.Is(err, session.ErrV3Handshake) {
		t.Fatalf("v2 reply err %v", err)
	}
}

func TestGroupSendOverHybridLiveSession(t *testing.T) {
	net := setupGroupNet(t)
	if !net.ab.left.Hybrid() || !session.Hybrid(net.ab.leftSess) {
		t.Fatal("pairwise group conversation is not hybrid")
	}
	report, err := net.a.group.SendText("hybrid-group")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Failed) != 0 || len(report.Delivered) != 2 {
		t.Fatalf("report %#v", report)
	}
}

func handshakePair(t *testing.T, alice, bob *ecdh.PrivateKey, requestID string) (session.HandshakeKey, session.HandshakeKey) {
	t.Helper()
	aliceKey, err := session.DeriveHandshakeKey(alice, bob.PublicKey(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	bobKey, err := session.DeriveHandshakeKey(bob, alice.PublicKey(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	return aliceKey, bobKey
}
