package connector

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/Aryagorjipour/surface/internal/session"
)

var (
	namedMu      sync.Mutex
	namedPriv    = map[string]*ecdh.PrivateKey{}
	handlerByMux sync.Map
)

func registerTestHandlers(h *Handlers, mux *http.ServeMux) {
	handlerByMux.Store(mux, h)
	h.Register(mux)
}

func testPeerPriv(name string) *ecdh.PrivateKey {
	if session.ValidPublic(name) {
		return nil
	}
	namedMu.Lock()
	defer namedMu.Unlock()
	if priv, ok := namedPriv[name]; ok {
		return priv
	}
	sum := sha256.Sum256([]byte("surface-test-peer:" + name))
	priv, err := ecdh.X25519().NewPrivateKey(sum[:])
	if err != nil {
		panic(err)
	}
	namedPriv[name] = priv
	return priv
}

func testPeerKey(name string) string {
	if name == "" || session.ValidPublic(name) {
		return name
	}
	if utf8.RuneCountInString(name) > DefaultConfig().MaxKeyChars {
		return name
	}
	return session.PublicText(testPeerPriv(name).PublicKey())
}

func peerJSON(key, address, state string) string {
	ref := testPeerKey(key)
	b, err := json.Marshal(map[string]string{
		"key": ref, "address": address, "state": state, "identity": ref,
	})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func connectJSON(fromKey, toKey, fromAddress string) string {
	b, err := json.Marshal(map[string]string{
		"from_key": testPeerKey(fromKey), "to_key": testPeerKey(toKey), "from_address": fromAddress,
	})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func sessionFor(t *testing.T, mux *http.ServeMux, name string) string {
	t.Helper()
	priv := testPeerPriv(name)
	if priv == nil {
		t.Fatalf("no private key for %s", name)
	}
	pub := session.PublicText(priv.PublicKey())
	chalBody, err := json.Marshal(map[string]string{"public_key": pub})
	if err != nil {
		t.Fatal(err)
	}
	rec := callMuxRaw(mux, http.MethodPost, "/auth/challenge", string(chalBody), "", testBearer)
	if rec.Code != http.StatusOK {
		t.Fatalf("challenge %d %s", rec.Code, rec.Body.String())
	}
	var chal challengeResponse
	if err := json.NewDecoder(rec.Body).Decode(&chal); err != nil {
		t.Fatal(err)
	}
	proof, err := session.ProveChallenge(priv, chal.ServerPublicKey, chal.ChallengeID, chal.Nonce, pub)
	if err != nil {
		t.Fatal(err)
	}
	verifyBody, err := json.Marshal(map[string]string{
		"challenge_id": chal.ChallengeID,
		"public_key":   pub,
		"proof":        proof,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec = callMuxRaw(mux, http.MethodPost, "/auth/verify", string(verifyBody), "", testBearer)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify %d %s", rec.Code, rec.Body.String())
	}
	var verified verifyResponse
	if err := json.NewDecoder(rec.Body).Decode(&verified); err != nil {
		t.Fatal(err)
	}
	if verified.SessionToken == "" {
		t.Fatal("empty session token")
	}
	return verified.SessionToken
}

func withPeerSession(t *testing.T, mux *http.ServeMux, body string) string {
	t.Helper()
	var req map[string]string
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		return body
	}
	key := req["key"]
	if !session.ValidPublic(key) {
		return body
	}
	if req["session_token"] != "" {
		return body
	}
	name := nameForKey(key)
	if name == "" {
		return body
	}
	req["session_token"] = sessionFor(t, mux, name)
	if req["identity"] == "" {
		req["identity"] = key
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func nameForKey(key string) string {
	namedMu.Lock()
	defer namedMu.Unlock()
	for name, priv := range namedPriv {
		if session.PublicText(priv.PublicKey()) == key {
			return name
		}
	}
	return ""
}

func postPeer(t *testing.T, mux *http.ServeMux, name, addr, state string) *httptest.ResponseRecorder {
	t.Helper()
	return postMux(mux, "/peers", withPeerSession(t, mux, peerJSON(name, addr, state)))
}

func peerPath(name string) string {
	return "/peers/" + testPeerKey(name)
}

func rewriteTestTarget(target string) string {
	switch {
	case strings.HasPrefix(target, "/peers/"):
		key := strings.TrimPrefix(target, "/peers/")
		if key != "" && !session.ValidPublic(key) && utf8.RuneCountInString(key) <= DefaultConfig().MaxKeyChars {
			return "/peers/" + testPeerKey(key)
		}
	case strings.HasPrefix(target, "/pending?key="):
		key := strings.TrimPrefix(target, "/pending?key=")
		if key != "" && !session.ValidPublic(key) && utf8.RuneCountInString(key) <= DefaultConfig().MaxKeyChars {
			return "/pending?key=" + testPeerKey(key)
		}
	}
	return target
}

func attachTestSession(mux *http.ServeMux, body, bearer string) string {
	var req map[string]string
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		return body
	}
	key := req["key"]
	if !session.ValidPublic(key) || req["session_token"] != "" {
		return body
	}
	name := nameForKey(key)
	if name == "" {
		return body
	}
	token := mintTestSession(mux, key)
	if token == "" {
		token = sessionQuiet(mux, name, bearer)
	}
	if token == "" {
		return body
	}
	req["session_token"] = token
	if req["identity"] == "" {
		req["identity"] = key
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return body
	}
	return string(raw)
}

func mintTestSession(mux *http.ServeMux, key string) string {
	raw, ok := handlerByMux.Load(mux)
	if !ok {
		return ""
	}
	h, _ := raw.(*Handlers)
	if h == nil {
		return ""
	}
	if key == "" {
		key = testPeerKey("lookup-caller")
	} else if !session.ValidPublic(key) {
		key = testPeerKey(key)
	}
	if !session.ValidPublic(key) {
		key = testPeerKey("lookup-caller")
	}
	h.ensureAuth()
	return issueSessionToken(h.sessionSecret, key, h.clock().Add(sessionTTL))
}

func mintTestMailboxSession(mux *http.ServeMux, key, mailboxKey string) string {
	raw, ok := handlerByMux.Load(mux)
	if !ok {
		return ""
	}
	h, _ := raw.(*Handlers)
	if h == nil {
		return ""
	}
	if key == "" || !session.ValidPublic(key) {
		key = testPeerKey("lookup-caller")
	}
	h.ensureAuth()
	return issueSessionTokenMailbox(h.sessionSecret, key, mailboxKey, h.clock().Add(sessionTTL))
}

func sessionQuiet(mux *http.ServeMux, name, bearer string) string {
	priv := testPeerPriv(name)
	if priv == nil {
		return ""
	}
	pub := session.PublicText(priv.PublicKey())
	chalBody, err := json.Marshal(map[string]string{"public_key": pub})
	if err != nil {
		return ""
	}
	rec := callMuxRaw(mux, http.MethodPost, "/auth/challenge", string(chalBody), "", bearer)
	if rec.Code != http.StatusOK {
		return ""
	}
	var chal challengeResponse
	if err := json.NewDecoder(rec.Body).Decode(&chal); err != nil {
		return ""
	}
	proof, err := session.ProveChallenge(priv, chal.ServerPublicKey, chal.ChallengeID, chal.Nonce, pub)
	if err != nil {
		return ""
	}
	verifyBody, err := json.Marshal(map[string]string{
		"challenge_id": chal.ChallengeID,
		"public_key":   pub,
		"proof":        proof,
	})
	if err != nil {
		return ""
	}
	rec = callMuxRaw(mux, http.MethodPost, "/auth/verify", string(verifyBody), "", bearer)
	if rec.Code != http.StatusOK {
		return ""
	}
	var verified verifyResponse
	if err := json.NewDecoder(rec.Body).Decode(&verified); err != nil {
		return ""
	}
	return verified.SessionToken
}
