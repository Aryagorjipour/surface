package mailboxclient

import (
	"net/http"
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
