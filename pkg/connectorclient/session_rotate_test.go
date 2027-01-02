package connectorclient

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
)

const (
	rotateHeader    = "Surface-Session-Token"
	rotateExpHeader = "Surface-Session-Expires"
	testSessionTTL  = 5 * time.Minute
	testHalfLife    = testSessionTTL / 2
	testGrace       = 30 * time.Second
)

type rotateServer struct {
	mu      sync.Mutex
	now     time.Time
	chal    map[string]*ecdh.PrivateKey
	nonce   map[string]string
	client  map[string]string
	tokens  map[string]tokenState
	n       int
	lookups int
	reauths int
}

type tokenState struct {
	pub     string
	issued  time.Time
	exp     time.Time
	rotated bool
	grace   time.Time
	next    string
}

func newRotateServer(now time.Time) *rotateServer {
	return &rotateServer{
		now:    now,
		chal:   map[string]*ecdh.PrivateKey{},
		nonce:  map[string]string{},
		client: map[string]string{},
		tokens: map[string]tokenState{},
	}
}

func (s *rotateServer) setNow(now time.Time) {
	s.mu.Lock()
	s.now = now
	s.mu.Unlock()
}

func (s *rotateServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	now := s.now
	s.mu.Unlock()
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
		s.mu.Lock()
		s.n++
		id := "chal-" + itoa(int64(s.n))
		nonceText := base64.RawURLEncoding.EncodeToString(nonce)
		s.chal[id] = priv
		s.nonce[id] = nonceText
		s.client[id] = req.PublicKey
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"challenge_id":      id,
			"nonce":             nonceText,
			"server_public_key": session.PublicText(priv.PublicKey()),
			"expires_at":        now.Add(time.Minute).UTC(),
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
		s.reauths++
		s.mu.Unlock()
		if priv == nil || client != req.PublicKey || !session.CheckChallenge(priv, req.PublicKey, req.ChallengeID, nonce, req.Proof) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		token := "sess-" + itoa(int64(s.n)) + "-" + req.PublicKey[:8]
		exp := now.Add(testSessionTTL)
		s.mu.Lock()
		s.tokens[token] = tokenState{pub: req.PublicKey, issued: now, exp: exp}
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_token": token,
			"public_key":    req.PublicKey,
			"expires_at":    exp.UTC(),
		})
	default:
		token := r.Header.Get("X-Surface-Session")
		s.mu.Lock()
		st, ok := s.tokens[token]
		if !ok || !now.Before(st.exp) || (st.rotated && !now.Before(st.grace)) {
			s.mu.Unlock()
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !st.rotated && !now.Before(st.issued.Add(testHalfLife)) {
			s.n++
			next := "rot-" + itoa(int64(s.n))
			nextExp := now.Add(testSessionTTL)
			st.rotated = true
			st.grace = now.Add(testGrace)
			st.next = next
			s.tokens[token] = st
			s.tokens[next] = tokenState{pub: st.pub, issued: now, exp: nextExp}
			w.Header().Set(rotateHeader, next)
			w.Header().Set(rotateExpHeader, nextExp.UTC().Format(time.RFC3339))
		} else if st.rotated && now.Before(st.grace) && st.next != "" {
			nextSt := s.tokens[st.next]
			w.Header().Set(rotateHeader, st.next)
			w.Header().Set(rotateExpHeader, nextSt.exp.UTC().Format(time.RFC3339))
		}
		s.lookups++
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(Peer{Key: "peer", Address: "127.0.0.1:9", State: "available", Identity: "peer"})
	}
}

func TestClientKeepsWorkingAcrossRotationsAndExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	srvState := newRotateServer(now)
	srv := httptest.NewServer(srvState)
	defer srv.Close()
	c, err := New(Config{
		BaseURL:    srv.URL,
		Identity:   testIdentity(t),
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return now }

	ctx := context.Background()
	if _, err := c.Lookup(ctx, "peer"); err != nil {
		t.Fatal(err)
	}
	first := c.token

	for i := 0; i < 3; i++ {
		now = now.Add(testHalfLife + time.Second)
		srvState.setNow(now)
		if _, err := c.Lookup(ctx, "peer"); err != nil {
			t.Fatalf("rotation %d: %v", i, err)
		}
		if c.token == "" || c.token == first && i == 0 {
			t.Fatalf("token did not rotate on pass %d", i)
		}
		first = c.token
	}

	now = now.Add(testSessionTTL + time.Second)
	srvState.setNow(now)
	if _, err := c.Lookup(ctx, "peer"); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	srvState.mu.Lock()
	reauths := srvState.reauths
	srvState.mu.Unlock()
	if reauths < 2 {
		t.Fatalf("expected re-auth after expiry, verifies %d", reauths)
	}
}
