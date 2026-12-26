package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type memPeer struct {
	address    string
	state      string
	identity   string
	mailboxKey string
	lastSeen   time.Time
}

type memPresence struct {
	mu     sync.Mutex
	now    func() time.Time
	window time.Duration
	peers  map[string]memPeer
}

func newMemPresence() *memPresence {
	return &memPresence{peers: make(map[string]memPeer), now: time.Now}
}

func (m *memPresence) clock() time.Time {
	if m.now == nil {
		return time.Now()
	}
	return m.now()
}

func (m *memPresence) SetNow(now func() time.Time) {
	if m == nil || now == nil {
		return
	}
	m.mu.Lock()
	m.now = now
	m.mu.Unlock()
}

func (m *memPresence) SetSilenceWindow(window time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.window = window
	m.mu.Unlock()
}

func (m *memPresence) silenceWindow() time.Duration {
	if m.window > 0 {
		return m.window
	}
	return DefaultExpiryConfig().SilenceWindow
}

func (m *memPresence) UpsertPeerMailbox(_ context.Context, key, address, state, identity, mailboxKey string) error {
	if key == "" || address == "" || state == "" {
		return fmt.Errorf("key, address and state are required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := m.peers[key]
	if mailboxKey == "" {
		mailboxKey = prev.mailboxKey
	}
	m.peers[key] = memPeer{
		address:    address,
		state:      state,
		identity:   identity,
		mailboxKey: mailboxKey,
		lastSeen:   m.clock(),
	}
	return nil
}

func (m *memPresence) GetPeer(_ context.Context, key string) (string, string, string, time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.peers[key]
	if !ok {
		return "", "", "", time.Time{}, fmt.Errorf("peer not found")
	}
	if PeerStale(p.lastSeen.Unix(), m.clock(), m.silenceWindow()) {
		delete(m.peers, key)
		return "", "", "", time.Time{}, fmt.Errorf("peer not found")
	}
	return p.address, p.state, p.identity, p.lastSeen, nil
}

func (m *memPresence) CountLivePeers(_ context.Context, now time.Time, window time.Duration) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, p := range m.peers {
		if !PeerStale(p.lastSeen.Unix(), now, window) {
			n++
		}
	}
	return n, nil
}

func (m *memPresence) Prune(_ context.Context, now time.Time, window time.Duration) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var keys []string
	for key, p := range m.peers {
		if PeerStale(p.lastSeen.Unix(), now, window) {
			keys = append(keys, key)
			delete(m.peers, key)
		}
	}
	return keys, nil
}

type memRequests struct {
	mu       sync.Mutex
	requests map[string]*ConnectRequest
	pending  map[string]map[string]struct{}
	peers    map[string]cachedPeer
}

func newMemRequests() *memRequests {
	return &memRequests{
		requests: make(map[string]*ConnectRequest),
		pending:  make(map[string]map[string]struct{}),
		peers:    make(map[string]cachedPeer),
	}
}

func (m *memRequests) SetRequest(_ context.Context, cr *ConnectRequest, _ time.Duration) error {
	if cr == nil {
		return fmt.Errorf("nil request")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *cr
	m.requests[cr.ID] = &cp
	if m.pending[cr.ToKey] == nil {
		m.pending[cr.ToKey] = make(map[string]struct{})
	}
	m.pending[cr.ToKey][cr.ID] = struct{}{}
	return nil
}

func (m *memRequests) DelRequest(_ context.Context, id, toKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.requests, id)
	if ids := m.pending[toKey]; ids != nil {
		delete(ids, id)
		if len(ids) == 0 {
			delete(m.pending, toKey)
		}
	}
	return nil
}

func (m *memRequests) PendingIDs(_ context.Context, toKey string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := m.pending[toKey]
	out := make([]string, 0, len(ids))
	for id := range ids {
		if _, ok := m.requests[id]; ok {
			out = append(out, id)
			continue
		}
		delete(ids, id)
	}
	return out, nil
}

func (m *memRequests) Load(_ context.Context) ([]storedRequest, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]storedRequest, 0, len(m.requests))
	for _, cr := range m.requests {
		out = append(out, storedRequest{ConnectRequest: *cr, ExpiresAt: cr.expiresAt})
	}
	return out, 0, nil
}

func (m *memRequests) GetPeer(_ context.Context, key string) (*cachedPeer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.peers[key]
	if !ok {
		return nil, fmt.Errorf("cache miss")
	}
	cp := p
	return &cp, nil
}

func (m *memRequests) SetPeer(_ context.Context, key string, p peerResponse, lastSeen int64, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peers[key] = cachedPeer{Key: p.Key, Address: p.Address, State: p.State, Identity: p.Identity, LastSeen: lastSeen}
	return nil
}

func (m *memRequests) DelPeer(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.peers, key)
	return nil
}

func TestNewHandlersWithMemoryFakes(t *testing.T) {
	presence := newMemPresence()
	requests := newMemRequests()
	h := NewHandlers(presence, requests, slog.New(slog.DiscardHandler), nil)
	h.SetBearer(testBearer)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	if rec := postPeer(t, mux, "alice", "127.0.0.1:8765", "available"); rec.Code != http.StatusOK {
		t.Fatalf("register alice %d %s", rec.Code, rec.Body.String())
	}
	if rec := postPeer(t, mux, "bob", "127.0.0.1:8766", "available"); rec.Code != http.StatusOK {
		t.Fatalf("register bob %d %s", rec.Code, rec.Body.String())
	}

	lookup := getReq(mux, peerPath("alice"), "")
	if lookup.Code != http.StatusOK {
		t.Fatalf("lookup alice %d %s", lookup.Code, lookup.Body.String())
	}
	var peer peerResponse
	if err := json.Unmarshal(lookup.Body.Bytes(), &peer); err != nil {
		t.Fatal(err)
	}
	if peer.Address != "127.0.0.1:8765" || peer.State != "available" {
		t.Fatalf("lookup %+v", peer)
	}

	connected := postMux(mux, "/connect", connectJSON("alice", "bob", "127.0.0.1:8765"))
	if connected.Code != http.StatusCreated {
		t.Fatalf("connect %d %s", connected.Code, connected.Body.String())
	}
	var created createdBody
	if err := json.Unmarshal(connected.Body.Bytes(), &created); err != nil || created.RequestID == "" {
		t.Fatalf("connect body %s", connected.Body.String())
	}

	pending := getReq(mux, "/pending?key=bob", "")
	if pending.Code != http.StatusOK {
		t.Fatalf("pending %d %s", pending.Code, pending.Body.String())
	}
	var views []requestView
	if err := json.Unmarshal(pending.Body.Bytes(), &views); err != nil {
		t.Fatal(err)
	}
	if len(views) != 1 || views[0].RequestID != created.RequestID {
		t.Fatalf("pending %+v", views)
	}

	accepted := postMux(mux, "/requests/"+created.RequestID+"/accept", "")
	requirePhrase(t, accepted, http.StatusOK, `{"status":"accepted"}`)
	again := postMux(mux, "/requests/"+created.RequestID+"/reject", "")
	requirePhrase(t, again, http.StatusConflict, `{"status":"accepted"}`)

	status := getReq(mux, "/requests/"+created.RequestID, "")
	if status.Code != http.StatusOK {
		t.Fatalf("status %d %s", status.Code, status.Body.String())
	}
	var view requestView
	if err := json.Unmarshal(status.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.Status != "accepted" {
		t.Fatalf("status %+v", view)
	}

	if err := h.LoadRequests(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestRestartWithSharedRequestLog(t *testing.T) {
	store := testStore(t)
	requests := newMemRequests()
	h := NewHandlers(store, requests, slog.New(slog.DiscardHandler), nil)
	h.SetBearer(testBearer)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	if rec := postMux(mux, "/peers", peerJSON("restart-log-target", "203.0.113.8:8", "available")); rec.Code != http.StatusOK {
		t.Fatalf("register target %d %s", rec.Code, rec.Body.String())
	}
	if rec := postMux(mux, "/peers", peerJSON("restart-log-caller", "203.0.113.9:9", "available")); rec.Code != http.StatusOK {
		t.Fatalf("register caller %d %s", rec.Code, rec.Body.String())
	}
	id := mustConnect(t, mux, "restart-log-caller", "restart-log-target", "203.0.113.9:9")
	if !pendingHas(pendingBodies(t, mux, "restart-log-target"), id, "pending") {
		t.Fatal("pending list omitted the new request")
	}

	h2 := NewHandlers(store, requests, slog.New(slog.DiscardHandler), nil)
	h2.SetBearer(testBearer)
	if err := h2.LoadRequests(context.Background()); err != nil {
		t.Fatal(err)
	}
	mux2 := http.NewServeMux()
	registerTestHandlers(h2, mux2)
	if !pendingHas(pendingBodies(t, mux2, "restart-log-target"), id, "pending") {
		t.Fatal("restarted handler did not list the pending request")
	}
	rec := getReq(mux2, "/requests/"+id, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"request_id":"`+id+`"`) || !strings.Contains(rec.Body.String(), `"status":"pending"`) {
		t.Fatalf("status body %s", rec.Body.String())
	}
}

func TestRestartWithoutRequestLog(t *testing.T) {
	store := testStore(t)
	h := NewHandlers(store, nil, slog.New(slog.DiscardHandler), nil)
	h.SetBearer(testBearer)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	if rec := postMux(mux, "/peers", peerJSON("restart-nil-target", "203.0.113.10:10", "available")); rec.Code != http.StatusOK {
		t.Fatalf("register target %d %s", rec.Code, rec.Body.String())
	}
	if rec := postMux(mux, "/peers", peerJSON("restart-nil-caller", "203.0.113.11:11", "available")); rec.Code != http.StatusOK {
		t.Fatalf("register caller %d %s", rec.Code, rec.Body.String())
	}
	id := mustConnect(t, mux, "restart-nil-caller", "restart-nil-target", "203.0.113.11:11")

	h2 := NewHandlers(store, nil, slog.New(slog.DiscardHandler), nil)
	h2.SetBearer(testBearer)
	if err := h2.LoadRequests(context.Background()); err != nil {
		t.Fatal(err)
	}
	mux2 := http.NewServeMux()
	registerTestHandlers(h2, mux2)
	rec := getReq(mux2, "/pending?key=restart-nil-target", "")
	requirePhrase(t, rec, http.StatusOK, "[]")
	rec = getReq(mux2, "/requests/"+id, "")
	requirePhrase(t, rec, http.StatusNotFound, "request not found")
	rec = postMux(mux2, "/requests/"+id+"/accept", "")
	requirePhrase(t, rec, http.StatusNotFound, "request not found")
}

func TestNewHandlersNilRequestLog(t *testing.T) {
	h := NewHandlers(newMemPresence(), nil, slog.New(slog.DiscardHandler), nil)
	h.SetBearer(testBearer)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	if rec := postPeer(t, mux, "nil-cache-a", "127.0.0.1:1", "available"); rec.Code != http.StatusOK {
		t.Fatalf("register %d %s", rec.Code, rec.Body.String())
	}
	if rec := postPeer(t, mux, "nil-cache-b", "127.0.0.1:2", "available"); rec.Code != http.StatusOK {
		t.Fatalf("register %d %s", rec.Code, rec.Body.String())
	}
	connected := postMux(mux, "/connect", connectJSON("nil-cache-a", "nil-cache-b", "127.0.0.1:1"))
	if connected.Code != http.StatusCreated {
		t.Fatalf("connect without redis %d %s", connected.Code, connected.Body.String())
	}
	if err := h.LoadRequests(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestNewHandlersNilTracerProvider(t *testing.T) {
	h := NewHandlers(newMemPresence(), nil, slog.New(slog.DiscardHandler), nil)
	mux := http.NewServeMux()
	h.Register(mux)
	rec := callMuxRaw(mux, http.MethodGet, "/health", "", "", "")
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("health %d %q", rec.Code, rec.Body.String())
	}
}

var (
	_ Presence   = (*memPresence)(nil)
	_ RequestLog = (*memRequests)(nil)
)
