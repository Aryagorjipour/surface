package connectorclient

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
)

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func testIdentity(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

type popServer struct {
	join     string
	mu       sync.Mutex
	chal     map[string]*ecdh.PrivateKey
	nonce    map[string]string
	client   map[string]string
	sessions map[string]string
	hits     atomic.Int64
	n        atomic.Int64
}

func newPOPServer(join string) *popServer {
	return &popServer{
		join:     join,
		chal:     map[string]*ecdh.PrivateKey{},
		nonce:    map[string]string{},
		client:   map[string]string{},
		sessions: map[string]string{},
	}
}

func (s *popServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.hits.Add(1)
	if s.join != "" && r.Header.Get("Authorization") != "Bearer "+s.join {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if s.join == "" && r.Header.Get("Authorization") != "" {
		http.Error(w, "unexpected join token", http.StatusBadRequest)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/auth/challenge":
		var req struct {
			PublicKey string `json:"public_key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			http.Error(w, "auth error", http.StatusInternalServerError)
			return
		}
		nonce, err := session.NewChallengeNonce()
		if err != nil {
			http.Error(w, "auth error", http.StatusInternalServerError)
			return
		}
		id := "chal-" + req.PublicKey[:8] + "-" + itoa(s.n.Add(1))
		nonceText := base64.RawURLEncoding.EncodeToString(nonce)
		s.mu.Lock()
		s.chal[id] = priv
		s.nonce[id] = nonceText
		s.client[id] = req.PublicKey
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"challenge_id":      id,
			"nonce":             nonceText,
			"server_public_key": session.PublicText(priv.PublicKey()),
			"expires_at":        time.Now().Add(time.Minute).UTC(),
		})
	case r.Method == http.MethodPost && r.URL.Path == "/auth/verify":
		var req struct {
			ChallengeID string `json:"challenge_id"`
			PublicKey   string `json:"public_key"`
			Proof       string `json:"proof"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		priv := s.chal[req.ChallengeID]
		nonce := s.nonce[req.ChallengeID]
		client := s.client[req.ChallengeID]
		s.mu.Unlock()
		if priv == nil || client != req.PublicKey || !session.CheckChallenge(priv, req.PublicKey, req.ChallengeID, nonce, req.Proof) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		token := "sess-" + req.PublicKey
		s.mu.Lock()
		s.sessions[token] = req.PublicKey
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_token": token,
			"public_key":    req.PublicKey,
			"expires_at":    time.Now().Add(time.Hour).UTC(),
		})
	default:
		token := r.Header.Get("X-Surface-Session")
		s.mu.Lock()
		_, ok := s.sessions[token]
		s.mu.Unlock()
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/peers":
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		case r.Method == http.MethodGet && r.URL.Path == "/peers/missing":
			http.Error(w, "not found", http.StatusNotFound)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/peers/"):
			key := strings.TrimPrefix(r.URL.Path, "/peers/")
			_ = json.NewEncoder(w).Encode(Peer{Key: key, Address: "127.0.0.1:9", State: "available", Identity: key})
		case r.Method == http.MethodPost && r.URL.Path == "/connect":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(ConnectResult{RequestID: "req-1", Status: "pending"})
		case r.Method == http.MethodGet && r.URL.Path == "/pending":
			_ = json.NewEncoder(w).Encode([]Request{{RequestID: "req-1", FromKey: "alice", Status: "pending"}})
		case r.Method == http.MethodPost && r.URL.Path == "/requests/req-1/accept":
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "accepted"})
		case r.Method == http.MethodPost && r.URL.Path == "/requests/req-1/reject":
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "rejected"})
		case r.Method == http.MethodGet && r.URL.Path == "/requests/req-1":
			_ = json.NewEncoder(w).Encode(Request{RequestID: "req-1", Status: "accepted", ToIdentity: "bob"})
		case r.Method == http.MethodPost && r.URL.Path == "/requests/req-1/ice":
			_ = json.NewEncoder(w).Encode(ICESignal{Ufrag: "u", Pwd: "p", Candidates: []string{"candidate:1 1 UDP 1 127.0.0.1 9 typ host"}})
		case r.Method == http.MethodGet && r.URL.Path == "/requests/req-1/ice":
			_ = json.NewEncoder(w).Encode(ICESignal{Ufrag: "ru", Pwd: "rp", Candidates: []string{"candidate:2 1 UDP 1 127.0.0.1 10 typ host"}})
		case r.Method == http.MethodPost && r.URL.Path == "/requests/req-1/punch":
			body, _ := io.ReadAll(r.Body)
			if string(body) == `{"done":true}` {
				_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"peer": "127.0.0.1:9"})
		case r.Method == http.MethodPut && r.URL.Path == "/mailbox/drop":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/mailbox/slot":
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodDelete && r.URL.Path == "/mailbox/drop":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/relay/credentials":
			_ = json.NewEncoder(w).Encode(RelayCredentials{
				Username:   "1:abc",
				Password:   "pw",
				TTLSeconds: 60,
				URLs:       []string{"turn:127.0.0.1:3478"},
				Realm:      "surface",
			})
		default:
			http.Error(w, "missing", http.StatusNotFound)
		}
	}
}

func TestNewRequiresIdentityAndBaseURL(t *testing.T) {
	if _, err := New(Config{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty: %v", err)
	}
	if _, err := New(Config{BaseURL: "http://example"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no identity: %v", err)
	}
}

func TestPOPAuthJoinTokenAndCalls(t *testing.T) {
	srv := httptest.NewServer(newPOPServer("join-secret"))
	defer srv.Close()
	c, err := New(Config{
		BaseURL:    srv.URL,
		Identity:   testIdentity(t),
		JoinToken:  "join-secret",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	token, err := c.Session(ctx)
	if err != nil || token == "" {
		t.Fatalf("session %q %v", token, err)
	}
	again, err := c.Session(ctx)
	if err != nil || again != token {
		t.Fatalf("cached session %q %v", again, err)
	}
	if err := c.Register(ctx, "127.0.0.1:9", "available"); err != nil {
		t.Fatal(err)
	}
	peer, err := c.Lookup(ctx, c.PublicKey())
	if err != nil || peer.Key != c.PublicKey() {
		t.Fatalf("lookup %+v %v", peer, err)
	}
	if _, err := c.Lookup(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	created, err := c.Connect(ctx, c.PublicKey(), c.PublicKey(), "127.0.0.1:9")
	if err != nil || created.RequestID != "req-1" {
		t.Fatalf("connect %+v %v", created, err)
	}
	pending, err := c.Pending(ctx, c.PublicKey())
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending %+v %v", pending, err)
	}
	if err := c.Accept(ctx, "req-1"); err != nil {
		t.Fatal(err)
	}
	if err := c.Reject(ctx, "req-1"); err != nil {
		t.Fatal(err)
	}
	got, err := c.GetRequest(ctx, "req-1")
	if err != nil || got.Status != "accepted" {
		t.Fatalf("get %+v %v", got, err)
	}
	addr, err := c.PunchTicket(ctx, "req-1", "abcd")
	if err != nil || addr != "127.0.0.1:9" {
		t.Fatalf("punch %q %v", addr, err)
	}
	if err := c.PunchDone(ctx, "req-1"); err != nil {
		t.Fatal(err)
	}
	if err := c.PostICESignal(ctx, "req-1", ICESignal{Ufrag: "u", Pwd: "p"}); err != nil {
		t.Fatal(err)
	}
	ice, err := c.GetICESignal(ctx, "req-1")
	if err != nil || ice.Ufrag != "ru" || ice.Pwd != "rp" || len(ice.Candidates) != 1 {
		t.Fatalf("ice %+v %v", ice, err)
	}
	if err := c.MailboxPut(ctx, "drop", []byte(`{"slot":"x"}`), "mbox"); err != nil {
		t.Fatal(err)
	}
	raw, err := c.MailboxPull(ctx, "slot", "mbox")
	if err != nil || string(raw) != "[]" {
		t.Fatalf("pull %s %v", raw, err)
	}
	if err := c.MailboxDelete(ctx, "drop", "mbox"); err != nil {
		t.Fatal(err)
	}
	creds, err := c.RelayCredentials(ctx)
	if err != nil || creds.Username != "1:abc" || creds.Realm != "surface" {
		t.Fatalf("relay %+v %v", creds, err)
	}
}

func TestRelayCredentialsDomainErrors(t *testing.T) {
	inner := newPOPServer("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/relay/credentials" {
			token := r.Header.Get("X-Surface-Session")
			inner.mu.Lock()
			_, ok := inner.sessions[token]
			inner.mu.Unlock()
			if !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"relay requires an active paid or enterprise entitlement"}`))
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	c, err := New(Config{BaseURL: srv.URL, Identity: testIdentity(t), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.RelayCredentials(context.Background()); !errors.Is(err, ErrRelayNotEntitled) {
		t.Fatalf("not entitled: %v", err)
	}

	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/relay/credentials" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"relay credential issuance is not configured"}`))
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer off.Close()
	c2, err := New(Config{BaseURL: off.URL, Identity: testIdentity(t), HTTPClient: off.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.RelayCredentials(context.Background()); !errors.Is(err, ErrRelayNotConfigured) {
		t.Fatalf("not configured: %v", err)
	}
}

func TestOptionalJoinToken(t *testing.T) {
	srv := httptest.NewServer(newPOPServer(""))
	defer srv.Close()
	c, err := New(Config{BaseURL: srv.URL, Identity: testIdentity(t), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Register(context.Background(), "127.0.0.1:9", "available"); err != nil {
		t.Fatal(err)
	}
}

func TestJoinTokenRequiredByServer(t *testing.T) {
	srv := httptest.NewServer(newPOPServer("needed"))
	defer srv.Close()
	c, err := New(Config{BaseURL: srv.URL, Identity: testIdentity(t), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Session(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("missing join: %v", err)
	}
}

func TestErrorMapping(t *testing.T) {
	cases := []struct {
		code int
		want error
	}{
		{http.StatusBadRequest, ErrInvalid},
		{http.StatusUnauthorized, ErrUnauthorized},
		{http.StatusForbidden, ErrForbidden},
		{http.StatusNotFound, ErrNotFound},
		{http.StatusConflict, ErrConflict},
		{http.StatusTooManyRequests, ErrRateLimited},
		{http.StatusInternalServerError, ErrUnavailable},
	}
	for _, tc := range cases {
		if err := mapStatus(tc.code); !errors.Is(err, tc.want) {
			t.Fatalf("%d: %v want %v", tc.code, err, tc.want)
		}
	}
	if mapStatus(http.StatusOK) != nil || mapStatus(http.StatusCreated) != nil {
		t.Fatal("success mapped")
	}
}

func TestRateLimitedLookup(t *testing.T) {
	inner := newPOPServer("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/challenge" || r.URL.Path == "/auth/verify" {
			inner.ServeHTTP(w, r)
			return
		}
		http.Error(w, "too many requests", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c, err := New(Config{BaseURL: srv.URL, Identity: testIdentity(t), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Lookup(context.Background(), "peer"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rate: %v", err)
	}
}

func TestNilTracerProviderIsNoop(t *testing.T) {
	srv := httptest.NewServer(newPOPServer(""))
	defer srv.Close()
	c, err := New(Config{BaseURL: srv.URL, Identity: testIdentity(t), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if c.tracer == nil {
		t.Fatal("nil tracer")
	}
	if _, err := c.Session(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentSessionAndLookup(t *testing.T) {
	srv := httptest.NewServer(newPOPServer(""))
	defer srv.Close()
	c, err := New(Config{BaseURL: srv.URL, Identity: testIdentity(t), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Session(ctx); err != nil {
				t.Errorf("session: %v", err)
			}
			if _, err := c.Lookup(ctx, c.PublicKey()); err != nil {
				t.Errorf("lookup: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestUnauthorizedRefresh(t *testing.T) {
	inner := newPOPServer("")
	var lookups atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && len(r.URL.Path) > len("/peers/") {
			if lookups.Add(1) == 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	c, err := New(Config{BaseURL: srv.URL, Identity: testIdentity(t), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	peer, err := c.Lookup(context.Background(), c.PublicKey())
	if err != nil || peer == nil {
		t.Fatalf("refresh lookup %+v %v", peer, err)
	}
}
