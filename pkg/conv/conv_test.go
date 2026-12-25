package conv

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
)

func TestTwoPeersChatOverPipe(t *testing.T) {
	alice, bob, aliceID, bobID := testIdentities(t)
	const requestID = "req-pipe"
	aliceKey, err := session.DeriveHandshakeKey(alice, bob.PublicKey(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	bobKey, err := session.DeriveHandshakeKey(bob, alice.PublicKey(), requestID)
	if err != nil {
		t.Fatal(err)
	}

	left, right := transport.Pipe()
	t.Cleanup(func() {
		_ = left.Close()
		_ = right.Close()
	})

	gate := NewGate(nil)
	gate.Remember(requestID, aliceID, bobID, aliceID, bobID, bobKey)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)

	errCh := make(chan error, 1)
	go func() {
		_, err := gate.Take(ctx, right, time.Now(), time.Time{}, func(*session.Session) {})
		errCh <- err
	}()
	dialerSess, err := gate.DialAdmitted(ctx, left, requestID, aliceID, bobID, aliceID, bobID, aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	listenerSess := gate.Session(requestID)
	if dialerSess == nil || listenerSess == nil {
		t.Fatal("missing session")
	}

	leftReg := NewRegistry(ctx, 4, time.Minute)
	rightReg := NewRegistry(ctx, 4, time.Minute)
	if _, err := leftReg.Attach(AttachReq{ID: requestID, Peer: bobID, Sess: dialerSess, Conn: left, Dialer: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := rightReg.Attach(AttachReq{ID: requestID, Peer: aliceID, Sess: listenerSess, Conn: right}); err != nil {
		t.Fatal(err)
	}

	focused, ok := leftReg.Focused()
	if !ok {
		t.Fatal("missing dialer chat")
	}
	if err := focused.SendText("hello-bob"); err != nil {
		t.Fatal(err)
	}
	ev := waitEvent(t, rightReg.Events(), EvPeerLine, requestID)
	if ev.Text != "hello-bob" {
		t.Fatalf("bob got %q", ev.Text)
	}

	focused, ok = rightReg.Focused()
	if !ok {
		t.Fatal("missing listener chat")
	}
	if err := focused.SendText("hello-alice"); err != nil {
		t.Fatal(err)
	}
	ev = waitEvent(t, leftReg.Events(), EvPeerLine, requestID)
	if ev.Text != "hello-alice" {
		t.Fatalf("alice got %q", ev.Text)
	}
}

func TestOfferCacheResendsFirstReply(t *testing.T) {
	var opened int
	var cache offerCache
	reply, reused, refused := cache.decide([]byte("offer-a"), func([]byte) ([]byte, error) {
		opened++
		return []byte("reply-a"), nil
	})
	if reused || refused || string(reply) != "reply-a" || opened != 1 {
		t.Fatalf("first %#v reused %v refused %v opened %d", reply, reused, refused, opened)
	}
	again, reused, refused := cache.decide([]byte("offer-a"), func([]byte) ([]byte, error) {
		t.Fatal("opened the same offer twice")
		return nil, nil
	})
	if !reused || refused || string(again) != "reply-a" {
		t.Fatalf("resend %q reused %v refused %v", again, reused, refused)
	}
	if _, reused, refused = cache.decide([]byte("offer-b"), func([]byte) ([]byte, error) {
		t.Fatal("opened a different offer")
		return nil, nil
	}); !refused || reused {
		t.Fatalf("different offer reused %v refused %v", reused, refused)
	}
}

func TestDeriveRelayTokenMatchesBothPeers(t *testing.T) {
	alice, bob, aliceID, bobID := testIdentities(t)
	const id = "req-relay"
	left, err := DeriveRelayToken(alice, bobID, id, aliceID, bobID)
	if err != nil {
		t.Fatal(err)
	}
	right, err := DeriveRelayToken(bob, aliceID, id, aliceID, bobID)
	if err != nil {
		t.Fatal(err)
	}
	if left == "" || left != right {
		t.Fatalf("tokens %q %q", left, right)
	}
}

func TestRegistryOwnsResumeGap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r := NewRegistry(ctx, 4, time.Minute)
	dialer, listener := admittedSessions(t, "req-own")
	left, right := transport.Pipe()
	t.Cleanup(func() {
		_ = left.Close()
		_ = right.Close()
	})
	c, err := r.Attach(AttachReq{ID: "req-own", Peer: "bob", Sess: dialer, Conn: left, Dialer: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = listener
	c.CloseLive()
	waitEvent(t, r.Events(), EvBroke, "req-own")
	if !r.Owns("bob") {
		t.Fatal("resume gap was invisible")
	}
	if !r.ExpectingResume() {
		t.Fatal("resume was not armed")
	}
}

func waitEvent(t *testing.T, events <-chan ConvEvent, kind EvKind, id ConvID) ConvEvent {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.Kind == kind && (id == "" || ev.ID == id) {
				return ev
			}
		case <-deadline:
			t.Fatalf("timeout waiting for kind %d id %s", kind, id)
			return ConvEvent{}
		}
	}
}

func testIdentities(t *testing.T) (*ecdh.PrivateKey, *ecdh.PrivateKey, string, string) {
	t.Helper()
	alice, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return alice, bob, session.PublicText(alice.PublicKey()), session.PublicText(bob.PublicKey())
}

func admittedSessions(t *testing.T, id string) (*session.Session, *session.Session) {
	t.Helper()
	alice, bob, aliceID, bobID := testIdentities(t)
	key, err := session.DeriveHandshakeKey(alice, bob.PublicKey(), id)
	if err != nil {
		t.Fatal(err)
	}
	offer, st, err := session.Offer(id, aliceID, bobID, aliceID, bobID, key)
	if err != nil {
		t.Fatal(err)
	}
	reply, listener, err := session.AcceptOffer(offer, id, aliceID, bobID, aliceID, bobID, key, false)
	if err != nil {
		t.Fatal(err)
	}
	dialer, err := session.FinishOffer(reply, st)
	if err != nil {
		t.Fatal(err)
	}
	return dialer, listener
}
