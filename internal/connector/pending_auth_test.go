package connector

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

func TestPendingUnauthSameWithoutAndWithKey(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	noKey := callMuxRaw(mux, http.MethodGet, "/pending", "", "", testBearer)
	withKey := callMuxRaw(mux, http.MethodGet, "/pending?key="+testPeerKey("alice"), "", "", testBearer)
	if noKey.Code != http.StatusUnauthorized {
		t.Fatalf("unauth without key: %d %s", noKey.Code, noKey.Body.String())
	}
	if withKey.Code != noKey.Code {
		t.Fatalf("unauth with key: %d %s, without key: %d %s", withKey.Code, withKey.Body.String(), noKey.Code, noKey.Body.String())
	}
	if strings.TrimSpace(withKey.Body.String()) != strings.TrimSpace(noKey.Body.String()) {
		t.Fatalf("unauth bodies differ: with key %q without key %q", withKey.Body.String(), noKey.Body.String())
	}
	if strings.Contains(noKey.Body.String(), "key query") {
		t.Fatalf("pre-auth key oracle: %s", noKey.Body.String())
	}

	authedNoKey := callMuxSession(mux, http.MethodGet, "/pending", "", "", testBearer, mintTestSession(mux, testPeerKey("alice")))
	if authedNoKey.Code != http.StatusBadRequest {
		t.Fatalf("authed missing key: %d %s", authedNoKey.Code, authedNoKey.Body.String())
	}
}
