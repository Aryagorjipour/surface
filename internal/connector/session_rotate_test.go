package connector

import (
	"fmt"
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

func TestRotatedOutTokensStayRefusedWhenBookFull(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	cfg := DefaultConfig()
	cfg.SourceAllowance = 1_000_000
	cfg.KeyAllowance = 1_000_000
	h.SetLimits(NewLimits(cfg))
	now := time.Unix(1_700_000_000, 0)
	h.SetNow(func() time.Time { return now })
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	const extra = 30
	n := maxRotatedTokens + extra
	keys := make([]string, n)
	tokens := make([]string, n)
	issued := now
	for i := 0; i < n; i++ {
		keys[i] = testPeerKey(fmt.Sprintf("rotate-full-%d", i))
		tokens[i] = mintTestSession(mux, keys[i])
	}

	now = issued.Add(sessionTTL/2 + time.Second)
	for i := 0; i < n; i++ {
		rec := callMuxSession(mux, http.MethodGet, "/pending?key="+keys[i], "", "", testBearer, tokens[i])
		if rec.Code != http.StatusOK {
			t.Fatalf("rotate %d: %d %s", i, rec.Code, rec.Body.String())
		}
		next := rec.Header().Get(SessionRotateHeader)
		if i < maxRotatedTokens {
			if next == "" || next == tokens[i] {
				t.Fatalf("rotate %d missing new token %q", i, next)
			}
			continue
		}
		if next != "" {
			t.Fatalf("full book rotated token %d: %q", i, next)
		}
	}

	now = now.Add(sessionGrace + time.Second)
	for i := 0; i < maxRotatedTokens; i++ {
		rec := callMuxSession(mux, http.MethodGet, "/pending?key="+keys[i], "", "", testBearer, tokens[i])
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("rotated-out token %d after grace: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	for i := maxRotatedTokens; i < n; i++ {
		rec := callMuxSession(mux, http.MethodGet, "/pending?key="+keys[i], "", "", testBearer, tokens[i])
		if rec.Code != http.StatusOK {
			t.Fatalf("unrotated token %d while book full: %d %s", i, rec.Code, rec.Body.String())
		}
		if rec.Header().Get(SessionRotateHeader) != "" {
			t.Fatalf("full book rotated unrotated token %d", i)
		}
	}

	now = issued.Add(sessionTTL - time.Second)
	for i := 0; i < maxRotatedTokens; i++ {
		rec := callMuxSession(mux, http.MethodGet, "/pending?key="+keys[i], "", "", testBearer, tokens[i])
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("rotated-out token %d before original expiry: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	for i := maxRotatedTokens; i < n; i++ {
		rec := callMuxSession(mux, http.MethodGet, "/pending?key="+keys[i], "", "", testBearer, tokens[i])
		if rec.Code != http.StatusOK {
			t.Fatalf("unrotated token %d before expiry: %d %s", i, rec.Code, rec.Body.String())
		}
	}

	now = issued.Add(sessionTTL)
	for i := 0; i < n; i++ {
		rec := callMuxSession(mux, http.MethodGet, "/pending?key="+keys[i], "", "", testBearer, tokens[i])
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("token %d at original expiry: %d %s", i, rec.Code, rec.Body.String())
		}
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
