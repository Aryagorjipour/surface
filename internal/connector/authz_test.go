package connector

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPerIdentityPendingAcceptAndRequestAccess(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	if rec := postPeer(t, mux, "alice", "127.0.0.1:9001", "available"); rec.Code != http.StatusOK {
		t.Fatalf("alice %d %s", rec.Code, rec.Body.String())
	}
	if rec := postPeer(t, mux, "bob", "127.0.0.1:9002", "available"); rec.Code != http.StatusOK {
		t.Fatalf("bob %d %s", rec.Code, rec.Body.String())
	}
	if rec := postPeer(t, mux, "carol", "127.0.0.1:9003", "available"); rec.Code != http.StatusOK {
		t.Fatalf("carol %d %s", rec.Code, rec.Body.String())
	}

	created := callMux(mux, http.MethodPost, "/connect", connectJSON("alice", "bob", "127.0.0.1:9001"), "")
	if created.Code != http.StatusCreated {
		t.Fatalf("connect %d %s", created.Code, created.Body.String())
	}
	var cr struct {
		ID string `json:"request_id"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &cr); err != nil || cr.ID == "" {
		t.Fatal(created.Body.String())
	}

	bobPending := callMuxSession(mux, http.MethodGet, "/pending?key="+testPeerKey("alice"), "", "", testBearer, mintTestSession(mux, testPeerKey("bob")))
	requirePhrase(t, bobPending, http.StatusForbidden, "forbidden")

	alicePending := callMux(mux, http.MethodGet, "/pending?key="+testPeerKey("alice"), "", "")
	if alicePending.Code != http.StatusOK {
		t.Fatalf("alice pending %d %s", alicePending.Code, alicePending.Body.String())
	}

	bobAcceptAsAlice := callMuxSession(mux, http.MethodPost, "/requests/"+cr.ID+"/accept", "", "", testBearer, mintTestSession(mux, testPeerKey("alice")))
	requirePhrase(t, bobAcceptAsAlice, http.StatusForbidden, "forbidden")
	carolAccept := callMuxSession(mux, http.MethodPost, "/requests/"+cr.ID+"/accept", "", "", testBearer, mintTestSession(mux, testPeerKey("carol")))
	requirePhrase(t, carolAccept, http.StatusForbidden, "forbidden")
	carolReject := callMuxSession(mux, http.MethodPost, "/requests/"+cr.ID+"/reject", "", "", testBearer, mintTestSession(mux, testPeerKey("carol")))
	requirePhrase(t, carolReject, http.StatusForbidden, "forbidden")

	carolStatus := callMuxSession(mux, http.MethodGet, "/requests/"+cr.ID, "", "", testBearer, mintTestSession(mux, testPeerKey("carol")))
	requirePhrase(t, carolStatus, http.StatusForbidden, "forbidden")

	aliceStatus := callMuxSession(mux, http.MethodGet, "/requests/"+cr.ID, "", "", testBearer, mintTestSession(mux, testPeerKey("alice")))
	if aliceStatus.Code != http.StatusOK {
		t.Fatalf("alice status %d %s", aliceStatus.Code, aliceStatus.Body.String())
	}
	bobStatus := callMuxSession(mux, http.MethodGet, "/requests/"+cr.ID, "", "", testBearer, mintTestSession(mux, testPeerKey("bob")))
	if bobStatus.Code != http.StatusOK {
		t.Fatalf("bob status %d %s", bobStatus.Code, bobStatus.Body.String())
	}

	accepted := callMux(mux, http.MethodPost, "/requests/"+cr.ID+"/accept", "", "")
	requireAccepted(t, accepted)

	carolPunch := callMuxSession(mux, http.MethodPost, "/requests/"+cr.ID+"/punch", `{"ticket":"00112233445566778899aabbccddeeff"}`, "", testBearer, mintTestSession(mux, testPeerKey("carol")))
	requirePhrase(t, carolPunch, http.StatusForbidden, "forbidden")
	alicePunch := callMuxSession(mux, http.MethodPost, "/requests/"+cr.ID+"/punch", `{"ticket":"00112233445566778899aabbccddeeff"}`, "", testBearer, mintTestSession(mux, testPeerKey("alice")))
	if alicePunch.Code != http.StatusOK {
		t.Fatalf("alice punch %d %s", alicePunch.Code, alicePunch.Body.String())
	}
	bobPunch := callMuxSession(mux, http.MethodPost, "/requests/"+cr.ID+"/punch", `{"ticket":"ffeeddccbbaa99887766554433221100"}`, "", testBearer, mintTestSession(mux, testPeerKey("bob")))
	if bobPunch.Code != http.StatusOK {
		t.Fatalf("bob punch %d %s", bobPunch.Code, bobPunch.Body.String())
	}
}

func TestConnectCallerMustMatchSession(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.DiscardHandler))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)
	if rec := postPeer(t, mux, "alice", "127.0.0.1:9001", "available"); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	if rec := postPeer(t, mux, "bob", "127.0.0.1:9002", "available"); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	rec := callMuxSession(mux, http.MethodPost, "/connect", connectJSON("alice", "bob", "127.0.0.1:9001"), "", testBearer, mintTestSession(mux, testPeerKey("bob")))
	requirePhrase(t, rec, http.StatusForbidden, "forbidden")
}

func TestJoinTokenOptionalAndRequired(t *testing.T) {
	store := testStore(t)
	h := NewHandlers(store, nil, slog.New(slog.DiscardHandler), nil)
	h.SetBearer(testBearer)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	missing := callMuxToken(mux, http.MethodPost, "/auth/challenge", `{"public_key":"`+testPeerKey("join-a")+`"}`, "", "")
	requirePhrase(t, missing, http.StatusUnauthorized, "unauthorized")
	wrong := callMuxToken(mux, http.MethodPost, "/auth/challenge", `{"public_key":"`+testPeerKey("join-a")+`"}`, "", "wrong-join")
	requirePhrase(t, wrong, http.StatusUnauthorized, "unauthorized")
	ok := callMuxToken(mux, http.MethodPost, "/auth/challenge", `{"public_key":"`+testPeerKey("join-a")+`"}`, "", testBearer)
	if ok.Code != http.StatusOK {
		t.Fatalf("join challenge %d %s", ok.Code, ok.Body.String())
	}

	open := NewHandlers(testStore(t), nil, slog.New(slog.DiscardHandler), nil)
	openMux := http.NewServeMux()
	registerTestHandlers(open, openMux)
	chal := callMuxToken(openMux, http.MethodPost, "/auth/challenge", `{"public_key":"`+testPeerKey("open-a")+`"}`, "", "")
	if chal.Code != http.StatusOK {
		t.Fatalf("open challenge %d %s", chal.Code, chal.Body.String())
	}
	noSession := callMuxRaw(openMux, http.MethodGet, peerPath("open-a"), "", "", "")
	requirePhrase(t, noSession, http.StatusUnauthorized, "unauthorized")
	if rec := postPeer(t, openMux, "open-a", "127.0.0.1:9010", "available"); rec.Code != http.StatusOK {
		t.Fatalf("open register %d %s", rec.Code, rec.Body.String())
	}
	lookup := callMux(openMux, http.MethodGet, peerPath("open-a"), "", "")
	if lookup.Code != http.StatusOK {
		t.Fatalf("open lookup %d %s", lookup.Code, lookup.Body.String())
	}
}

func registerMinted(t *testing.T, mux *http.ServeMux, name, addr, state string) *httptest.ResponseRecorder {
	t.Helper()
	key := testPeerKey(name)
	body, err := json.Marshal(map[string]string{
		"key": key, "address": addr, "state": state, "identity": key, "session_token": mintTestSession(mux, key),
	})
	if err != nil {
		t.Fatal(err)
	}
	return callMuxRaw(mux, http.MethodPost, "/peers", string(body), "", testBearer)
}

func TestAuthChallengeSourceRateLimit(t *testing.T) {
	h := newTestHandlers(testStore(t), nil, slog.New(slog.DiscardHandler))
	cfg := DefaultConfig()
	cfg.SourceAllowance = 2
	cfg.KeyAllowance = 1
	h.SetLimits(NewLimits(cfg))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	body := `{"public_key":"` + testPeerKey("rate-auth") + `"}`
	if rec := callMux(mux, http.MethodPost, "/auth/challenge", body, "198.51.100.10:10"); rec.Code != http.StatusOK {
		t.Fatalf("challenge 1 %d", rec.Code)
	}
	if rec := callMux(mux, http.MethodPost, "/auth/challenge", body, "198.51.100.10:11"); rec.Code != http.StatusOK {
		t.Fatalf("challenge 2 %d", rec.Code)
	}
	requirePhrase(t, callMux(mux, http.MethodPost, "/auth/challenge", body, "198.51.100.10:12"), http.StatusTooManyRequests, "too many requests")
	if rec := callMux(mux, http.MethodPost, "/auth/challenge", body, "198.51.100.11:10"); rec.Code != http.StatusOK {
		t.Fatalf("other source challenge %d", rec.Code)
	}
}

func TestUnauthenticatedRegisterDoesNotChargeKey(t *testing.T) {
	h := newTestHandlers(testStore(t), nil, slog.New(slog.DiscardHandler))
	cfg := DefaultConfig()
	cfg.SourceAllowance = 100
	cfg.KeyAllowance = 1
	h.SetLimits(NewLimits(cfg))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	body := peerJSON("rate-peer", "127.0.0.1:9020", "available")
	requirePhrase(t, callMuxRaw(mux, http.MethodPost, "/peers", body, "198.51.100.30:30", testBearer), http.StatusUnauthorized, "unauthorized")
	if rec := registerMinted(t, mux, "rate-peer", "127.0.0.1:9020", "available"); rec.Code != http.StatusOK {
		t.Fatalf("authenticated register %d %s", rec.Code, rec.Body.String())
	}
}

func TestRegisterAndLookupKeyRateLimit(t *testing.T) {
	h := newTestHandlers(testStore(t), nil, slog.New(slog.DiscardHandler))
	cfg := DefaultConfig()
	cfg.SourceAllowance = 100
	cfg.KeyAllowance = 2
	h.SetLimits(NewLimits(cfg))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	if rec := registerMinted(t, mux, "rate-peer", "127.0.0.1:9020", "available"); rec.Code != http.StatusOK {
		t.Fatalf("register %d %s", rec.Code, rec.Body.String())
	}
	if rec := registerMinted(t, mux, "rate-peer", "127.0.0.1:9020", "busy"); rec.Code != http.StatusOK {
		t.Fatalf("register again %d %s", rec.Code, rec.Body.String())
	}
	requirePhrase(t, registerMinted(t, mux, "rate-peer", "127.0.0.1:9020", "available"), http.StatusTooManyRequests, "too many requests")

	if rec := registerMinted(t, mux, "rate-look", "127.0.0.1:9021", "available"); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	look := testPeerKey("rate-look")
	if rec := getReq(mux, "/peers/"+look, "198.51.100.20:20"); rec.Code != http.StatusOK {
		t.Fatalf("lookup 1 %d %s", rec.Code, rec.Body.String())
	}
	requirePhrase(t, getReq(mux, "/peers/"+look, "198.51.100.21:21"), http.StatusTooManyRequests, "too many requests")
}

func TestPunchHTTPAndUDPRateLimit(t *testing.T) {
	h := newTestHandlers(testStore(t), nil, slog.New(slog.DiscardHandler))
	cfg := DefaultConfig()
	cfg.SourceAllowance = 6
	cfg.KeyAllowance = 100
	h.SetLimits(NewLimits(cfg))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)
	if rec := registerMinted(t, mux, "punch-a", "127.0.0.1:9030", "available"); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	if rec := registerMinted(t, mux, "punch-b", "127.0.0.1:9031", "available"); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	created := callMux(mux, http.MethodPost, "/connect", connectJSON("punch-a", "punch-b", "127.0.0.1:9030"), "")
	if created.Code != http.StatusCreated {
		t.Fatalf("connect %d %s", created.Code, created.Body.String())
	}
	var cr struct {
		ID string `json:"request_id"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &cr); err != nil {
		t.Fatal(err)
	}
	if rec := callMux(mux, http.MethodPost, "/requests/"+cr.ID+"/accept", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("accept %d %s", rec.Code, rec.Body.String())
	}
	ticket := `{"ticket":"00112233445566778899aabbccddeeff"}`
	if rec := callMux(mux, http.MethodPost, "/requests/"+cr.ID+"/punch", ticket, ""); rec.Code != http.StatusOK {
		t.Fatalf("punch 1 %d %s", rec.Code, rec.Body.String())
	}
	if rec := callMux(mux, http.MethodPost, "/requests/"+cr.ID+"/punch", ticket, ""); rec.Code != http.StatusOK {
		t.Fatalf("punch 2 %d %s", rec.Code, rec.Body.String())
	}
	requirePhrase(t, callMux(mux, http.MethodPost, "/requests/"+cr.ID+"/punch", ticket, ""), http.StatusTooManyRequests, "too many requests")

	udp := newTestHandlers(testStore(t), nil, slog.New(slog.DiscardHandler))
	ucfg := DefaultConfig()
	ucfg.SourceAllowance = 1
	udp.SetLimits(NewLimits(ucfg))
	raw, _ := mustPunchTicket(t)
	udp.NotePunch(raw, "198.51.100.90:9090")
	udp.punchMu.Lock()
	noted := len(udp.punches().udp)
	udp.punchMu.Unlock()
	if noted != 1 {
		t.Fatalf("first udp note %d", noted)
	}
	other, _ := mustPunchTicket(t)
	udp.NotePunch(other, "198.51.100.90:9091")
	udp.punchMu.Lock()
	noted = len(udp.punches().udp)
	udp.punchMu.Unlock()
	if noted != 1 {
		t.Fatalf("rate-limited udp stored extra ticket")
	}
}
