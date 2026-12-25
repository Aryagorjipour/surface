package connector

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/internal/session"
)

func TestRegisterWithoutProofLeavesRowUnchanged(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.DiscardHandler))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	if rec := postPeer(t, mux, "owner", "127.0.0.1:9001", "available"); rec.Code != http.StatusOK {
		t.Fatalf("owner register %d %s", rec.Code, rec.Body.String())
	}
	key := testPeerKey("owner")
	addr, state, identity, _, err := store.GetPeer(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}

	missing := callMuxRaw(mux, http.MethodPost, "/peers", peerJSON("owner", "127.0.0.1:9002", "busy"), "", testBearer)
	requirePhrase(t, missing, http.StatusUnauthorized, "unauthorized")

	otherToken := sessionFor(t, mux, "intruder")
	wrong, err := json.Marshal(map[string]string{
		"key": key, "address": "127.0.0.1:9003", "state": "busy", "identity": key, "session_token": otherToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	denied := callMuxRaw(mux, http.MethodPost, "/peers", string(wrong), "", testBearer)
	requirePhrase(t, denied, http.StatusForbidden, "forbidden")

	gotAddr, gotState, gotIdentity, _, err := store.GetPeer(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if gotAddr != addr || gotState != state || gotIdentity != identity {
		t.Fatalf("row changed: %s %s %s", gotAddr, gotState, gotIdentity)
	}
}

func TestChallengeReplayAndExpiryRejected(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.DiscardHandler))
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	h.SetNow(func() time.Time { return now })
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := session.PublicText(priv.PublicKey())
	chal := issueChallenge(t, mux, pub)
	proof, err := session.ProveChallenge(priv, chal.ServerPublicKey, chal.ChallengeID, chal.Nonce, pub)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"challenge_id": chal.ChallengeID, "public_key": pub, "proof": proof})
	if err != nil {
		t.Fatal(err)
	}
	first := callMux(mux, http.MethodPost, "/auth/verify", string(body), "")
	if first.Code != http.StatusOK {
		t.Fatalf("first verify %d %s", first.Code, first.Body.String())
	}
	replay := callMux(mux, http.MethodPost, "/auth/verify", string(body), "")
	requirePhrase(t, replay, http.StatusForbidden, "forbidden")

	chal = issueChallenge(t, mux, pub)
	proof, err = session.ProveChallenge(priv, chal.ServerPublicKey, chal.ChallengeID, chal.Nonce, pub)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(challengeTTL + time.Second)
	body, err = json.Marshal(map[string]string{"challenge_id": chal.ChallengeID, "public_key": pub, "proof": proof})
	if err != nil {
		t.Fatal(err)
	}
	expired := callMux(mux, http.MethodPost, "/auth/verify", string(body), "")
	requirePhrase(t, expired, http.StatusForbidden, "forbidden")
}

func TestSameDisplayLabelRegistersDistinctKeys(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.DiscardHandler))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	if rec := postPeer(t, mux, "label-alice", "127.0.0.1:9001", "available"); rec.Code != http.StatusOK {
		t.Fatalf("first %d %s", rec.Code, rec.Body.String())
	}
	if rec := postPeer(t, mux, "label-bob", "127.0.0.1:9002", "available"); rec.Code != http.StatusOK {
		t.Fatalf("second %d %s", rec.Code, rec.Body.String())
	}
	a, b := testPeerKey("label-alice"), testPeerKey("label-bob")
	if a == b {
		t.Fatal("labels produced the same public key")
	}
	gotA := getReq(mux, "/peers/"+a, "")
	gotB := getReq(mux, "/peers/"+b, "")
	if gotA.Code != http.StatusOK || gotB.Code != http.StatusOK {
		t.Fatalf("lookup %d %d", gotA.Code, gotB.Code)
	}
	var peerA, peerB peerResponse
	if err := json.Unmarshal(gotA.Body.Bytes(), &peerA); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(gotB.Body.Bytes(), &peerB); err != nil {
		t.Fatal(err)
	}
	if peerA.Address != "127.0.0.1:9001" || peerB.Address != "127.0.0.1:9002" {
		t.Fatalf("overwrite: %+v %+v", peerA, peerB)
	}
}

func TestLegacyNameKeyedPeersDroppedOnOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy.db")
	url := "file:" + path
	enc := make([]byte, 32)
	store, err := Open(context.Background(), url, "", enc)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertPeer(context.Background(), "alice", "127.0.0.1:9001", "available", "pub-alice"); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(context.Background(), url, "", enc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if _, _, _, _, err := reopened.GetPeer(context.Background(), "alice"); err == nil || err.Error() != "peer not found" {
		t.Fatalf("legacy row survived: %v", err)
	}
}

func issueChallenge(t *testing.T, mux *http.ServeMux, pub string) challengeResponse {
	t.Helper()
	body, err := json.Marshal(map[string]string{"public_key": pub})
	if err != nil {
		t.Fatal(err)
	}
	rec := callMux(mux, http.MethodPost, "/auth/challenge", string(body), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("challenge %d %s", rec.Code, rec.Body.String())
	}
	var chal challengeResponse
	if err := json.NewDecoder(rec.Body).Decode(&chal); err != nil {
		t.Fatal(err)
	}
	return chal
}
