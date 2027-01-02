package connector

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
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
		Enabled:      true,
		Origin:       srv.URL,
		Key:          priv,
		Allow:        allowList,
		Block:        blockList,
		Limits:       limits,
		HTTP:         srv.Client(),
		AllowPrivate: true,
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
		Enabled:      true,
		Origin:       a.orig,
		Key:          a.key,
		Allow:        []fedAllow{{origin: b.orig}},
		HTTP:         a.srv.Client(),
		AllowPrivate: true,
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
		Enabled:      true,
		Origin:       a.orig,
		Key:          a.key,
		Allow:        []fedAllow{{origin: b.orig}},
		HTTP:         a.srv.Client(),
		AllowPrivate: true,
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

func restrictFedAllow(t *testing.T, n *fedNode, allow ...string) {
	t.Helper()
	items := make([]fedAllow, 0, len(allow))
	for _, origin := range allow {
		items = append(items, fedAllow{origin: origin})
	}
	n.h.SetFederation(FederationConfig{
		Enabled:      true,
		Origin:       n.orig,
		Key:          n.key,
		Allow:        items,
		HTTP:         n.srv.Client(),
		AllowPrivate: true,
	})
}

func remoteUserGET(t *testing.T, n *fedNode, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+testBearer)
	req.Header.Set(SessionHeader, token)
	rec := httptest.NewRecorder()
	n.mux.ServeHTTP(rec, req)
	return rec
}

func TestFederationOutboundAllowListRefusesUnknownOrigin(t *testing.T) {
	a := startFedNode(t, "", "", nil)
	b := startFedNode(t, "", "", nil)
	restrictFedAllow(t, a, a.orig, b.orig)

	var hits atomic.Int32
	rogue := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fedPeerResponse{
			Key:      testPeerKey("fed-rogue"),
			Identity: testPeerKey("fed-rogue"),
			Address:  "127.0.0.1:19999",
			State:    "available",
		})
	}))
	t.Cleanup(rogue.Close)

	if rec := postPeer(t, a.mux, "fed-allow-alice", "127.0.0.1:9101", "available"); rec.Code != http.StatusOK {
		t.Fatalf("alice register %d %s", rec.Code, rec.Body.String())
	}
	token := mintTestSession(a.mux, testPeerKey("fed-allow-alice"))
	peer := testPeerKey("fed-rogue") + "@" + rogue.URL

	lookup := remoteUserGET(t, a, "/remote/lookup?peer="+peer, token)
	if lookup.Code != http.StatusForbidden {
		t.Fatalf("lookup status %d %s", lookup.Code, lookup.Body.String())
	}
	prekeys := remoteUserGET(t, a, "/remote/prekeys?peer="+peer, token)
	if prekeys.Code != http.StatusForbidden {
		t.Fatalf("prekeys status %d %s", prekeys.Code, prekeys.Body.String())
	}

	body, _ := json.Marshal(map[string]string{
		"from_key":     testPeerKey("fed-allow-alice"),
		"to_key":       peer,
		"from_address": "127.0.0.1:9101",
	})
	req := httptest.NewRequest(http.MethodPost, "/connect", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testBearer)
	req.Header.Set(SessionHeader, token)
	req.Header.Set("Content-Type", "application/json")
	connect := httptest.NewRecorder()
	a.mux.ServeHTTP(connect, req)
	if connect.Code != http.StatusForbidden {
		t.Fatalf("connect status %d %s", connect.Code, connect.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("refused origin received %d requests", hits.Load())
	}
}

func TestFederationLookupRejectsMismatchedIdentity(t *testing.T) {
	a := startFedNode(t, "", "", nil)
	want := testPeerKey("fed-want")
	other := testPeerKey("fed-other")
	rogue := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fedPeerResponse{
			Key:      other,
			Identity: other,
			Address:  "203.0.113.9:4444",
			State:    "available",
			PreKeys: &PreKeyBundleJSON{
				IdentityKey: other,
			},
		})
	}))
	t.Cleanup(rogue.Close)
	restrictFedAllow(t, a, a.orig, rogue.URL)

	if rec := postPeer(t, a.mux, "fed-mismatch-alice", "127.0.0.1:9101", "available"); rec.Code != http.StatusOK {
		t.Fatalf("alice register %d %s", rec.Code, rec.Body.String())
	}
	token := mintTestSession(a.mux, testPeerKey("fed-mismatch-alice"))
	peer := want + "@" + rogue.URL

	lookup := remoteUserGET(t, a, "/remote/lookup?peer="+peer, token)
	if lookup.Code != http.StatusBadGateway {
		t.Fatalf("lookup status %d %s", lookup.Code, lookup.Body.String())
	}
	prekeys := remoteUserGET(t, a, "/remote/prekeys?peer="+peer, token)
	if prekeys.Code != http.StatusBadGateway {
		t.Fatalf("prekeys status %d %s", prekeys.Code, prekeys.Body.String())
	}

	bound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fedPeerResponse{
			Key:      want,
			Identity: want,
			Address:  "203.0.113.9:4444",
			State:    "available",
			PreKeys: &PreKeyBundleJSON{
				IdentityKey: other,
			},
		})
	}))
	t.Cleanup(bound.Close)
	restrictFedAllow(t, a, a.orig, bound.URL)
	prekeys = remoteUserGET(t, a, "/remote/prekeys?peer="+want+"@"+bound.URL, token)
	if prekeys.Code != http.StatusBadGateway {
		t.Fatalf("prekeys identity status %d %s", prekeys.Code, prekeys.Body.String())
	}
}

func TestFederationDoesNotFollowRedirects(t *testing.T) {
	a := startFedNode(t, "", "", nil)
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fedPeerResponse{
			Key:      testPeerKey("fed-redir"),
			Identity: testPeerKey("fed-redir"),
			Address:  "127.0.0.1:9102",
			State:    "available",
		})
	}))
	t.Cleanup(target.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(redirector.Close)
	restrictFedAllow(t, a, a.orig, redirector.URL)

	if rec := postPeer(t, a.mux, "fed-redir-alice", "127.0.0.1:9101", "available"); rec.Code != http.StatusOK {
		t.Fatalf("alice register %d %s", rec.Code, rec.Body.String())
	}
	token := mintTestSession(a.mux, testPeerKey("fed-redir-alice"))
	peer := testPeerKey("fed-redir") + "@" + redirector.URL
	lookup := remoteUserGET(t, a, "/remote/lookup?peer="+peer, token)
	if lookup.Code == http.StatusOK {
		t.Fatalf("redirected lookup succeeded %s", lookup.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("redirect target received %d requests", hits.Load())
	}
}

func TestFederationOpenModeRefusesPrivateOrigins(t *testing.T) {
	a := startFedNode(t, "", "", nil)
	a.h.SetFederation(FederationConfig{
		Enabled: true,
		Origin:  a.orig,
		Key:     a.key,
		HTTP:    a.srv.Client(),
	})

	var hits atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fedPeerResponse{
			Key:      testPeerKey("fed-private"),
			Identity: testPeerKey("fed-private"),
			Address:  "127.0.0.1:9102",
			State:    "available",
		})
	}))
	t.Cleanup(local.Close)

	if rec := postPeer(t, a.mux, "fed-private-alice", "127.0.0.1:9101", "available"); rec.Code != http.StatusOK {
		t.Fatalf("alice register %d %s", rec.Code, rec.Body.String())
	}
	token := mintTestSession(a.mux, testPeerKey("fed-private-alice"))

	loopback := remoteUserGET(t, a, "/remote/lookup?peer="+testPeerKey("fed-private")+"@"+local.URL, token)
	if loopback.Code != http.StatusForbidden && loopback.Code != http.StatusBadGateway {
		t.Fatalf("loopback status %d %s", loopback.Code, loopback.Body.String())
	}
	_, port, err := net.SplitHostPort(strings.TrimPrefix(local.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	localhost := remoteUserGET(t, a, "/remote/lookup?peer="+testPeerKey("fed-private")+"@http://localhost:"+port, token)
	if localhost.Code != http.StatusForbidden && localhost.Code != http.StatusBadGateway {
		t.Fatalf("localhost status %d %s", localhost.Code, localhost.Body.String())
	}
	metadata := remoteUserGET(t, a, "/remote/lookup?peer="+testPeerKey("fed-private")+"@http://169.254.169.254", token)
	if metadata.Code != http.StatusForbidden && metadata.Code != http.StatusBadGateway {
		t.Fatalf("metadata status %d %s", metadata.Code, metadata.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("private origin received %d requests", hits.Load())
	}

	a.h.SetFederation(FederationConfig{
		Enabled:      true,
		Origin:       a.orig,
		Key:          a.key,
		HTTP:         a.srv.Client(),
		AllowPrivate: true,
	})
	allowed := remoteUserGET(t, a, "/remote/lookup?peer="+testPeerKey("fed-private")+"@"+local.URL, token)
	if allowed.Code != http.StatusOK {
		t.Fatalf("opt-in lookup %d %s", allowed.Code, allowed.Body.String())
	}
	if hits.Load() == 0 {
		t.Fatal("opt-in lookup made no request")
	}
}

func TestFederationRedirectBodyIsNotAPeer(t *testing.T) {
	a := startFedNode(t, "", "", nil)
	want := testPeerKey("fed-3xx")
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location", "http://127.0.0.1:9/fed/v1/peers/"+want)
		w.WriteHeader(http.StatusFound)
		_ = json.NewEncoder(w).Encode(fedPeerResponse{
			Key:      want,
			Identity: want,
			Address:  "203.0.113.9:4444",
			State:    "available",
		})
	}))
	t.Cleanup(redirector.Close)
	restrictFedAllow(t, a, a.orig, redirector.URL)

	if rec := postPeer(t, a.mux, "fed-3xx-alice", "127.0.0.1:9101", "available"); rec.Code != http.StatusOK {
		t.Fatalf("alice register %d %s", rec.Code, rec.Body.String())
	}
	token := mintTestSession(a.mux, testPeerKey("fed-3xx-alice"))
	lookup := remoteUserGET(t, a, "/remote/lookup?peer="+want+"@"+redirector.URL, token)
	if lookup.Code != http.StatusBadGateway {
		t.Fatalf("3xx status %d %s", lookup.Code, lookup.Body.String())
	}
	if strings.Contains(lookup.Body.String(), "203.0.113.9:4444") {
		t.Fatalf("3xx body parsed as peer %s", lookup.Body.String())
	}
}

func TestFederationHTTPClientIgnoresProxy(t *testing.T) {
	proxyURL, err := url.Parse("http://127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = http.ProxyURL(proxyURL)
	client := fedHTTPClient(&http.Client{Transport: base, Timeout: time.Second}, false)
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport %T", client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("cloned federation transport still uses a proxy")
	}

	plain := fedHTTPClient(nil, false)
	tr, ok = plain.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("default transport %T", plain.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("default federation transport still uses a proxy")
	}
}

func TestFederationProxyEnvDoesNotReachPrivateOrigin(t *testing.T) {
	var proxyHits, targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fedPeerResponse{
			Key:      testPeerKey("fed-proxy"),
			Identity: testPeerKey("fed-proxy"),
			Address:  "127.0.0.1:9102",
			State:    "available",
		})
	}))
	t.Cleanup(target.Close)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		http.Error(w, "proxy", http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)

	proxyTransport := http.DefaultTransport.(*http.Transport).Clone()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxyTransport.Proxy = http.ProxyURL(proxyURL)

	a := startFedNode(t, "", "", nil)
	a.h.SetFederation(FederationConfig{
		Enabled: true,
		Origin:  a.orig,
		Key:     a.key,
		HTTP:    &http.Client{Transport: proxyTransport, Timeout: time.Second},
	})
	if rec := postPeer(t, a.mux, "fed-proxy-alice", "127.0.0.1:9101", "available"); rec.Code != http.StatusOK {
		t.Fatalf("alice register %d %s", rec.Code, rec.Body.String())
	}
	token := mintTestSession(a.mux, testPeerKey("fed-proxy-alice"))
	lookup := remoteUserGET(t, a, "/remote/lookup?peer="+testPeerKey("fed-proxy")+"@"+target.URL, token)
	if lookup.Code != http.StatusForbidden && lookup.Code != http.StatusBadGateway {
		t.Fatalf("proxy lookup status %d %s", lookup.Code, lookup.Body.String())
	}
	if targetHits.Load() != 0 {
		t.Fatalf("private origin received %d requests", targetHits.Load())
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("proxy received %d requests", proxyHits.Load())
	}
}
