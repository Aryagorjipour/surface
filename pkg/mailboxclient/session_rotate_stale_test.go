package mailboxclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func rotateHeaders(token string, exp time.Time) http.Header {
	h := make(http.Header)
	h.Set("Surface-Session-Token", token)
	h.Set("Surface-Session-Expires", exp.UTC().Format(time.RFC3339))
	return h
}

func TestTakeRotatedKeepsNewerTokenWhenOlderArrivesLate(t *testing.T) {
	box, err := Open(Config{
		Dir: t.TempDir(), Me: "alice", TTL: time.Hour,
		Busy: func(string) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	newerExp := time.Unix(1_700_000_400, 0).UTC()
	olderExp := time.Unix(1_700_000_200, 0).UTC()

	box.takeRotated(rotateHeaders("newer-token", newerExp))
	if got := box.sessionToken(); got != "newer-token" {
		t.Fatalf("newer rotation: token %q", got)
	}

	box.takeRotated(rotateHeaders("older-token", olderExp))
	if got := box.sessionToken(); got != "newer-token" {
		t.Fatalf("older rotation replaced newer token: %q", got)
	}
}

func TestTakeRotatedAdoptsSingleNewerRotation(t *testing.T) {
	box, err := Open(Config{
		Dir: t.TempDir(), Me: "alice", TTL: time.Hour,
		Busy:    func(string) bool { return false },
		Session: "held-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	nextExp := time.Unix(1_700_000_400, 0).UTC()
	box.takeRotated(rotateHeaders("rotated-token", nextExp))
	if got := box.sessionToken(); got != "rotated-token" {
		t.Fatalf("single rotation: token %q", got)
	}
}

func TestSetSessionExpiryKeepsNewerTokenWhenOlderArrivesLate(t *testing.T) {
	box, err := Open(Config{
		Dir: t.TempDir(), Me: "alice", TTL: time.Hour,
		Busy: func(string) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	oldExp := time.Unix(1_700_000_200, 0).UTC()
	midExp := time.Unix(1_700_000_300, 0).UTC()
	newExp := time.Unix(1_700_000_400, 0).UTC()

	box.SetSession("T1", oldExp)
	box.SetSession("T2", newExp)
	box.takeRotated(rotateHeaders("older-token", midExp))
	if got := box.sessionToken(); got != "T2" {
		t.Fatalf("older rotation replaced SetSession token: %q", got)
	}
}

func TestHTTPLeaveAdoptsRotationWithoutDeadlock(t *testing.T) {
	nextExp := time.Unix(1_700_000_400, 0).UTC()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Surface-Session-Token", "rotated-token")
		w.Header().Set("Surface-Session-Expires", nextExp.Format(time.RFC3339))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	bob, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	box, err := Open(Config{
		Dir: t.TempDir(), Me: "alice", TTL: time.Hour, Endpoint: srv.URL,
		Busy: func(string) bool { return false },
		HTTP: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := box.Hold("bob", bob.Public().String()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := box.Leave(context.Background(), "bob", "one")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Leave blocked while adopting a rotated session")
	}
	if got := box.sessionToken(); got != "rotated-token" {
		t.Fatalf("rotation token %q", got)
	}
}
