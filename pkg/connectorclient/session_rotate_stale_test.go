package connectorclient

import (
	"net/http"
	"testing"
	"time"
)

func rotateHeaders(token string, exp time.Time) http.Header {
	h := make(http.Header)
	h.Set(rotateHeader, token)
	h.Set(rotateExpHeader, exp.UTC().Format(time.RFC3339))
	return h
}

func TestTakeRotatedKeepsNewerTokenWhenOlderArrivesLate(t *testing.T) {
	c := &Client{}
	newerExp := time.Unix(1_700_000_400, 0).UTC()
	olderExp := time.Unix(1_700_000_200, 0).UTC()

	c.takeRotated(rotateHeaders("newer-token", newerExp))
	if c.token != "newer-token" || !c.exp.Equal(newerExp) {
		t.Fatalf("newer rotation: token %q exp %v", c.token, c.exp)
	}

	c.takeRotated(rotateHeaders("older-token", olderExp))
	if c.token != "newer-token" || !c.exp.Equal(newerExp) {
		t.Fatalf("older rotation replaced newer token: token %q exp %v", c.token, c.exp)
	}
}

func TestTakeRotatedAdoptsSingleNewerRotation(t *testing.T) {
	heldExp := time.Unix(1_700_000_100, 0).UTC()
	nextExp := time.Unix(1_700_000_400, 0).UTC()
	c := &Client{token: "held-token", exp: heldExp}

	c.takeRotated(rotateHeaders("rotated-token", nextExp))
	if c.token != "rotated-token" || !c.exp.Equal(nextExp) {
		t.Fatalf("single rotation: token %q exp %v", c.token, c.exp)
	}
}
