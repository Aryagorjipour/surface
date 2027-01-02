package connector

import (
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"
)

func TestSessionExpiresAfterTTL(t *testing.T) {
	if sessionTTL != 5*time.Minute {
		t.Fatalf("sessionTTL %s", sessionTTL)
	}
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Unix(1_700_000_000, 0)
	h.SetNow(func() time.Time { return now })
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	token := mintTestSession(mux, testPeerKey("alice"))
	ok := callMuxSession(mux, http.MethodGet, "/peers/"+testPeerKey("alice"), "", "", testBearer, token)
	if ok.Code != http.StatusOK && ok.Code != http.StatusNotFound {
		t.Fatalf("fresh token %d %s", ok.Code, ok.Body.String())
	}

	now = now.Add(sessionTTL)
	expired := callMuxSession(mux, http.MethodGet, "/peers/"+testPeerKey("alice"), "", "", testBearer, token)
	if expired.Code != http.StatusUnauthorized {
		t.Fatalf("expired token %d %s", expired.Code, expired.Body.String())
	}
}

func TestSessionRotationPastHalfLife(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Unix(1_700_000_000, 0)
	h.SetNow(func() time.Time { return now })
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	token := mintTestSession(mux, testPeerKey("alice"))
	early := callMuxSession(mux, http.MethodGet, "/peers/"+testPeerKey("bob"), "", "", testBearer, token)
	if early.Header().Get(SessionRotateHeader) != "" {
		t.Fatalf("rotated before half-life: %s", early.Header().Get(SessionRotateHeader))
	}

	now = now.Add(sessionTTL/2 + time.Second)
	rotated := callMuxSession(mux, http.MethodGet, "/peers/"+testPeerKey("bob"), "", "", testBearer, token)
	next := rotated.Header().Get(SessionRotateHeader)
	if next == "" || next == token {
		t.Fatalf("missing rotated token %q status %d %s", next, rotated.Code, rotated.Body.String())
	}
	if rotated.Header().Get(SessionRotateExpHeader) == "" {
		t.Fatal("missing rotated expiry")
	}
	useNew := callMuxSession(mux, http.MethodGet, "/peers/"+testPeerKey("bob"), "", "", testBearer, next)
	if useNew.Code != http.StatusOK && useNew.Code != http.StatusNotFound {
		t.Fatalf("new token %d %s", useNew.Code, useNew.Body.String())
	}

	now = now.Add(sessionGrace / 2)
	grace := callMuxSession(mux, http.MethodGet, "/peers/"+testPeerKey("bob"), "", "", testBearer, token)
	if grace.Code != http.StatusOK && grace.Code != http.StatusNotFound {
		t.Fatalf("old token inside grace %d %s", grace.Code, grace.Body.String())
	}

	now = now.Add(sessionGrace)
	after := callMuxSession(mux, http.MethodGet, "/peers/"+testPeerKey("bob"), "", "", testBearer, token)
	if after.Code != http.StatusUnauthorized {
		t.Fatalf("old token after grace %d %s", after.Code, after.Body.String())
	}
	reuse := callMuxSession(mux, http.MethodGet, "/peers/"+testPeerKey("bob"), "", "", testBearer, token)
	if reuse.Code != http.StatusUnauthorized {
		t.Fatalf("reused old token after grace %d %s", reuse.Code, reuse.Body.String())
	}
}

func TestSessionRotationKeepsMailboxBinding(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Unix(1_700_000_000, 0)
	h.SetNow(func() time.Time { return now })
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	h.ensureAuth()
	token := issueSessionTokenMailbox(h.sessionSecret, testPeerKey("alice"), "", now.Add(sessionTTL))
	now = now.Add(sessionTTL/2 + time.Second)
	rec := callMuxSession(mux, http.MethodGet, "/peers/"+testPeerKey("bob"), "", "", testBearer, token)
	next := rec.Header().Get(SessionRotateHeader)
	if next == "" {
		t.Fatal("expected rotation")
	}
	pub, mailbox, ok := parseSession(h.sessionSecret, next, now)
	if !ok || pub != testPeerKey("alice") || mailbox != "" {
		t.Fatalf("rotated parse pub=%s mailbox=%s ok=%v", pub, mailbox, ok)
	}
}

func TestVerifyIssuesFiveMinuteSession(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Unix(1_700_000_000, 0)
	h.SetNow(func() time.Time { return now })
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	token := sessionFor(t, mux, "alice")
	_, _, ok := parseSession(h.sessionSecret, token, now)
	if !ok {
		t.Fatal("fresh verify token rejected")
	}
	if _, _, ok := parseSession(h.sessionSecret, token, now.Add(sessionTTL)); ok {
		t.Fatal("token still valid at TTL")
	}
}
