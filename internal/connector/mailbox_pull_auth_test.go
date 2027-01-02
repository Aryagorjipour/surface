package connector

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMailboxPullChecksSessionBeforeSlot(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait, err := h.MountMailbox(ctx, mux, time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if wait != nil {
			wait()
		}
	}()

	badSlot := "/mailbox/not-a-slot"
	unauth := callMuxRaw(mux, http.MethodGet, badSlot, "", "", testBearer)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("invalid session + invalid slot: %d %s", unauth.Code, unauth.Body.String())
	}
	if strings.Contains(strings.ToLower(unauth.Body.String()), "invalid") {
		t.Fatalf("slot error before auth: %s", unauth.Body.String())
	}

	badSession := callMuxSession(mux, http.MethodGet, badSlot, "", "", testBearer, "not-a-session")
	if badSession.Code != http.StatusUnauthorized {
		t.Fatalf("bad session + invalid slot: %d %s", badSession.Code, badSession.Body.String())
	}

	okSession := mintTestSession(mux, testPeerKey("alice"))
	slotErr := callMuxSession(mux, http.MethodGet, badSlot, "", "", testBearer, okSession)
	if slotErr.Code != http.StatusBadRequest {
		t.Fatalf("valid session + invalid slot: %d %s", slotErr.Code, slotErr.Body.String())
	}
}
