package connector

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fedNode struct {
	h    *Handlers
	mux  *http.ServeMux
	srv  *httptest.Server
	key  ed25519.PrivateKey
	pub  string
	orig string
}

func startFedNode(t *testing.T, allow, block string, limits *FedLimits) *fedNode {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.DiscardHandler))
	cfg := DefaultConfig()
	cfg.SourceAllowance = 100000
	cfg.KeyAllowance = 100000
	h.SetLimits(NewLimits(cfg))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	allowList, err := parseFedAllow(allow)
	if err != nil {
		t.Fatal(err)
	}
	blockList, err := parseFedBlock(block)
	if err != nil {
		t.Fatal(err)
	}
	h.SetFederation(FederationConfig{
		Enabled: true,
		Origin:  srv.URL,
		Key:     priv,
		Allow:   allowList,
		Block:   blockList,
		Limits:  limits,
		HTTP:    srv.Client(),
	})
	return &fedNode{h: h, mux: mux, srv: srv, key: priv, pub: fedPublicText(priv), orig: srv.URL}
}

func signFed(t *testing.T, from *fedNode, dest, method, path string, body []byte, version string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, dest+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	if version != "" {
		req.Header.Set(fedHeaderVersion, version)
	}
	req.Header.Set(fedHeaderOrigin, from.orig)
	req.Header.Set(fedHeaderKey, from.pub)
	req.Header.Set(fedHeaderTimestamp, ts)
	req.Header.Set(fedHeaderSig, fedSign(from.key, fedVersion, method, path, ts, body))
	return req
}

func TestFederationDisabled(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.DiscardHandler))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)
	rec := callMuxRaw(mux, http.MethodGet, "/fed/v1/peers/"+testPeerKey("fed-off"), "", "", "")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), fedDisabledPhrase) {
		t.Fatalf("disabled %d %s", rec.Code, rec.Body.String())
	}

	token := mintTestSession(mux, testPeerKey("fed-off-caller"))
	req := httptest.NewRequest(http.MethodGet, "/remote/lookup?peer="+testPeerKey("fed-off")+"@http://127.0.0.1:9", nil)
	req.Header.Set("Authorization", "Bearer "+testBearer)
	req.Header.Set(SessionHeader, token)
	out := httptest.NewRecorder()
	mux.ServeHTTP(out, req)
	if out.Code != http.StatusForbidden || !strings.Contains(out.Body.String(), fedDisabledPhrase) {
		t.Fatalf("outbound disabled %d %s", out.Code, out.Body.String())
	}
}

func TestFederationVersionMismatch(t *testing.T) {
	n := startFedNode(t, "", "", nil)
	req, err := http.NewRequest(http.MethodGet, n.srv.URL+"/fed/v1/peers/"+testPeerKey("fed-ver"), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte(fedVersionPhrase)) {
		t.Fatalf("missing version %d %s", resp.StatusCode, body)
	}

	req = signFed(t, n, n.srv.URL, http.MethodGet, "/fed/v1/peers/"+testPeerKey("fed-ver"), nil, "2")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte(fedVersionPhrase)) {
		t.Fatalf("bad version %d %s", resp.StatusCode, body)
	}
}

func TestFederationRejectsUnauthenticatedAndDisallowed(t *testing.T) {
	a := startFedNode(t, "", "", nil)
	b := startFedNode(t, a.orig, "", nil)
	a.h.SetFederation(FederationConfig{
		Enabled: true,
		Origin:  a.orig,
		Key:     a.key,
		Allow:   []fedAllow{{origin: b.orig}},
		HTTP:    a.srv.Client(),
	})

	req, err := http.NewRequest(http.MethodGet, b.srv.URL+"/fed/v1/peers/"+testPeerKey("fed-auth"), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(fedHeaderVersion, fedVersion)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth %d", resp.StatusCode)
	}

	c := startFedNode(t, "", "", nil)
	path := "/fed/v1/peers/" + testPeerKey("fed-auth")
	signed := signFed(t, c, b.srv.URL, http.MethodGet, path, nil, fedVersion)
	resp, err = http.DefaultClient.Do(signed)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("disallowed %d %s", resp.StatusCode, body)
	}

	blocked := startFedNode(t, "", a.orig, nil)
	ok := signFed(t, a, blocked.srv.URL, http.MethodGet, path, nil, fedVersion)
	resp, err = http.DefaultClient.Do(ok)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked %d", resp.StatusCode)
	}
}

func TestFederationLookupAndConnect(t *testing.T) {
	a := startFedNode(t, "", "", nil)
	b := startFedNode(t, a.orig, "", nil)
	a.h.SetFederation(FederationConfig{
		Enabled: true,
		Origin:  a.orig,
		Key:     a.key,
		Allow:   []fedAllow{{origin: b.orig}},
		HTTP:    a.srv.Client(),
	})

	if rec := postPeer(t, b.mux, "fed-bob", "127.0.0.1:9102", "available"); rec.Code != http.StatusOK {
		t.Fatalf("bob register %d %s", rec.Code, rec.Body.String())
	}
	if rec := postPeer(t, a.mux, "fed-alice", "127.0.0.1:9101", "available"); rec.Code != http.StatusOK {
		t.Fatalf("alice register %d %s", rec.Code, rec.Body.String())
	}

	aliceTok := mintTestSession(a.mux, testPeerKey("fed-alice"))
	peer := testPeerKey("fed-bob") + "@" + b.orig
	req := httptest.NewRequest(http.MethodGet, "/remote/lookup?peer="+peer, nil)
	req.Header.Set("Authorization", "Bearer "+testBearer)
	req.Header.Set(SessionHeader, aliceTok)
	rec := httptest.NewRecorder()
	a.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("lookup %d %s", rec.Code, rec.Body.String())
	}
	var got peerResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Identity != testPeerKey("fed-bob") || got.Address != "127.0.0.1:9102" {
		t.Fatalf("peer %+v", got)
	}

	body, _ := json.Marshal(map[string]string{
		"from_key":     testPeerKey("fed-alice"),
		"to_key":       peer,
		"from_address": "127.0.0.1:9101",
	})
	req = httptest.NewRequest(http.MethodPost, "/connect", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testBearer)
	req.Header.Set(SessionHeader, aliceTok)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	a.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("connect %d %s", rec.Code, rec.Body.String())
	}
	var created createdBody
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.RequestID == "" {
		t.Fatalf("created %+v %v", created, err)
	}

	bobTok := mintTestSession(b.mux, testPeerKey("fed-bob"))
	req = httptest.NewRequest(http.MethodGet, "/pending?key="+testPeerKey("fed-bob"), nil)
	req.Header.Set("Authorization", "Bearer "+testBearer)
	req.Header.Set(SessionHeader, bobTok)
	rec = httptest.NewRecorder()
	b.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("pending %d %s", rec.Code, rec.Body.String())
	}
	var pending []requestView
	if err := json.Unmarshal(rec.Body.Bytes(), &pending); err != nil || len(pending) != 1 {
		t.Fatalf("pending %s", rec.Body.String())
	}
	if pending[0].FromOrigin != a.orig || pending[0].FromKey != testPeerKey("fed-alice") {
		t.Fatalf("pending %+v", pending[0])
	}

	req = httptest.NewRequest(http.MethodPost, "/requests/"+created.RequestID+"/accept", nil)
	req.Header.Set("Authorization", "Bearer "+testBearer)
	req.Header.Set(SessionHeader, bobTok)
	rec = httptest.NewRecorder()
	b.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("accept %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/requests/"+created.RequestID, nil)
	req.Header.Set("Authorization", "Bearer "+testBearer)
	req.Header.Set(SessionHeader, aliceTok)
	rec = httptest.NewRecorder()
	a.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}
	var view requestView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil || view.Status != "accepted" {
		t.Fatalf("status %s", rec.Body.String())
	}
}

func TestFederationFloodDoesNotLimitLocal(t *testing.T) {
	limits := NewFedLimits(3, 3)
	a := startFedNode(t, "", "", nil)
	b := startFedNode(t, a.orig, "", limits)
	path := "/fed/v1/peers/" + testPeerKey("fed-flood")
	var last int
	for i := 0; i < 5; i++ {
		req := signFed(t, a, b.srv.URL, http.MethodGet, path, nil, fedVersion)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		last = resp.StatusCode
		_ = resp.Body.Close()
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("flood status %d", last)
	}

	if rec := postPeer(t, b.mux, "fed-local", "127.0.0.1:9103", "available"); rec.Code != http.StatusOK {
		t.Fatalf("local register %d %s", rec.Code, rec.Body.String())
	}
	tok := mintTestSession(b.mux, testPeerKey("fed-local"))
	req := httptest.NewRequest(http.MethodGet, "/peers/"+testPeerKey("fed-local"), nil)
	req.Header.Set("Authorization", "Bearer "+testBearer)
	req.Header.Set(SessionHeader, tok)
	rec := httptest.NewRecorder()
	b.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("local lookup %d %s", rec.Code, rec.Body.String())
	}
}

func TestFederationExpiredTimestamp(t *testing.T) {
	a := startFedNode(t, "", "", nil)
	b := startFedNode(t, a.orig, "", nil)
	path := "/fed/v1/peers/" + testPeerKey("fed-exp")
	req, err := http.NewRequest(http.MethodGet, b.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := strconv.FormatInt(time.Now().Add(-2*time.Minute).Unix(), 10)
	req.Header.Set(fedHeaderVersion, fedVersion)
	req.Header.Set(fedHeaderOrigin, a.orig)
	req.Header.Set(fedHeaderKey, a.pub)
	req.Header.Set(fedHeaderTimestamp, ts)
	req.Header.Set(fedHeaderSig, fedSign(a.key, fedVersion, http.MethodGet, path, ts, nil))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired %d", resp.StatusCode)
	}
}
