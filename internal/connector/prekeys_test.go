package connector

import (
	"crypto/ecdh"
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	"github.com/Aryagorjipour/surface/pkg/session"
)

func TestPreKeyUploadAuthAndSignature(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, nil)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	bob, bobStore := testSessionIdentity(t)
	bundle, opks := mustPublishMaterial(t, bobStore)
	body := mustUploadJSON(t, bundle, opks)

	alice, _ := testSessionIdentity(t)
	aliceTok := mintTestSession(mux, publicText(t, alice.PublicKey()))
	rec := callMuxSession(mux, http.MethodPut, "/prekeys", body, "", testBearer, aliceTok)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mismatch status %d %s", rec.Code, rec.Body.String())
	}

	bobTok := mintTestSession(mux, publicText(t, bob.PublicKey()))
	bad := bundle
	bad.SignedPreKeySig = append([]byte(nil), bundle.SignedPreKeySig...)
	bad.SignedPreKeySig[0] ^= 0xff
	rec = callMuxSession(mux, http.MethodPut, "/prekeys", mustUploadJSON(t, bad, opks), "", testBearer, bobTok)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad sig status %d %s", rec.Code, rec.Body.String())
	}

	rec = callMuxSession(mux, http.MethodPut, "/prekeys", body, "", testBearer, bobTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload status %d %s", rec.Code, rec.Body.String())
	}
	var uploaded struct {
		OK        bool `json:"ok"`
		Remaining int  `json:"remaining_one_time_prekeys"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&uploaded); err != nil {
		t.Fatal(err)
	}
	if !uploaded.OK {
		t.Fatal("upload reply missing ok")
	}

	missing := callMuxSession(mux, http.MethodGet, "/prekeys/"+publicText(t, alice.PublicKey()), "", "", testBearer, aliceTok)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing status %d", missing.Code)
	}
}

func TestConcurrentPreKeyFetchSingleUse(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, nil)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	bob, bobStore := testSessionIdentity(t)
	if err := bobStore.GenerateOneTimePreKeys(4); err != nil {
		t.Fatal(err)
	}
	bundle, opks := mustPublishMaterial(t, bobStore)
	bobKey := publicText(t, bob.PublicKey())
	bobTok := mintTestSession(mux, bobKey)
	if rec := callMuxSession(mux, http.MethodPut, "/prekeys", mustUploadJSON(t, bundle, opks), "", testBearer, bobTok); rec.Code != http.StatusOK {
		t.Fatalf("upload %d %s", rec.Code, rec.Body.String())
	}

	alice, _ := testSessionIdentity(t)
	aliceTok := mintTestSession(mux, publicText(t, alice.PublicKey()))
	const n = 12
	got := make([]PreKeyBundleJSON, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			rec := callMuxSession(mux, http.MethodGet, "/prekeys/"+bobKey, "", "", testBearer, aliceTok)
			if rec.Code != http.StatusOK {
				t.Errorf("fetch %d", rec.Code)
				return
			}
			if err := json.NewDecoder(rec.Body).Decode(&got[i]); err != nil {
				t.Errorf("decode %v", err)
			}
		}(i)
	}
	wg.Wait()

	seen := map[uint32]int{}
	withOPK := 0
	var replay session.PreKeyBundle
	for _, item := range got {
		if item.OneTimePreKey == nil {
			continue
		}
		withOPK++
		seen[item.OneTimePreKey.ID]++
		if seen[item.OneTimePreKey.ID] > 1 {
			t.Fatalf("opk %d handed out twice", item.OneTimePreKey.ID)
		}
		decoded, err := decodeTestBundle(item)
		if err != nil {
			t.Fatal(err)
		}
		replay = decoded
	}
	if withOPK != 4 {
		t.Fatalf("popped %d opks", withOPK)
	}

	initiator, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	initial, _, err := session.InitiateX3DH(initiator, replay, session.X3DHOptions{FirstPlaintext: []byte("once")})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := session.RespondX3DH(bobStore, initial, session.X3DHOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := session.RespondX3DH(bobStore, initial, session.X3DHOptions{}); err == nil {
		t.Fatal("replayed one-time prekey opened")
	}
}

func TestPreKeyDrainThenRefillReportsRemaining(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, nil)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	bob, bobStore := testSessionIdentity(t)
	if err := bobStore.GenerateOneTimePreKeys(2); err != nil {
		t.Fatal(err)
	}
	bundle, opks := mustPublishMaterial(t, bobStore)
	bobKey := publicText(t, bob.PublicKey())
	bobTok := mintTestSession(mux, bobKey)
	if got := uploadRemaining(t, mux, bobTok, bundle, opks); got != 2 {
		t.Fatalf("initial remaining %d", got)
	}
	alice, _ := testSessionIdentity(t)
	aliceTok := mintTestSession(mux, publicText(t, alice.PublicKey()))
	for i := 0; i < 2; i++ {
		rec := callMuxSession(mux, http.MethodGet, "/prekeys/"+bobKey, "", "", testBearer, aliceTok)
		if rec.Code != http.StatusOK {
			t.Fatalf("fetch %d", rec.Code)
		}
	}
	if got := uploadRemaining(t, mux, bobTok, bundle, opks); got != 0 {
		t.Fatalf("drained remaining %d", got)
	}
	if err := bobStore.GenerateOneTimePreKeys(3); err != nil {
		t.Fatal(err)
	}
	bundle, opks = mustPublishMaterial(t, bobStore)
	if got := uploadRemaining(t, mux, bobTok, bundle, opks); got != 3 {
		t.Fatalf("refilled remaining %d", got)
	}
}

func uploadRemaining(t *testing.T, mux *http.ServeMux, token string, bundle session.PreKeyBundle, opks []session.OneTimePreKey) int {
	t.Helper()
	rec := callMuxSession(mux, http.MethodPut, "/prekeys", mustUploadJSON(t, bundle, opks), "", testBearer, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload %d %s", rec.Code, rec.Body.String())
	}
	var uploaded struct {
		Remaining int `json:"remaining_one_time_prekeys"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&uploaded); err != nil {
		t.Fatal(err)
	}
	return uploaded.Remaining
}

func TestPreKeyReuploadDoesNotResurrectConsumed(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, nil)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	bob, bobStore := testSessionIdentity(t)
	if err := bobStore.GenerateOneTimePreKeys(1); err != nil {
		t.Fatal(err)
	}
	bundle, opks := mustPublishMaterial(t, bobStore)
	bobKey := publicText(t, bob.PublicKey())
	bobTok := mintTestSession(mux, bobKey)
	if rec := callMuxSession(mux, http.MethodPut, "/prekeys", mustUploadJSON(t, bundle, opks), "", testBearer, bobTok); rec.Code != http.StatusOK {
		t.Fatalf("upload %d", rec.Code)
	}
	alice, _ := testSessionIdentity(t)
	aliceTok := mintTestSession(mux, publicText(t, alice.PublicKey()))
	rec := callMuxSession(mux, http.MethodGet, "/prekeys/"+bobKey, "", "", testBearer, aliceTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("fetch %d", rec.Code)
	}
	var first PreKeyBundleJSON
	if err := json.NewDecoder(rec.Body).Decode(&first); err != nil {
		t.Fatal(err)
	}
	if first.OneTimePreKey == nil {
		t.Fatal("expected popped opk")
	}
	if rec := callMuxSession(mux, http.MethodPut, "/prekeys", mustUploadJSON(t, bundle, opks), "", testBearer, bobTok); rec.Code != http.StatusOK {
		t.Fatalf("reupload %d", rec.Code)
	}
	rec = callMuxSession(mux, http.MethodGet, "/prekeys/"+bobKey, "", "", testBearer, aliceTok)
	var second PreKeyBundleJSON
	if err := json.NewDecoder(rec.Body).Decode(&second); err != nil {
		t.Fatal(err)
	}
	if second.OneTimePreKey != nil {
		t.Fatalf("consumed opk resurrected: %+v", second.OneTimePreKey)
	}
}

func TestPreKeyUploadRejectsBadPQBundle(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, nil)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	bob, bobStore := testSessionIdentity(t)
	if _, err := bobStore.RotatePQPreKey(); err != nil {
		t.Fatal(err)
	}
	bundle, opks := mustPublishMaterial(t, bobStore)
	if !bundle.HasPQPreKey() {
		t.Fatal("expected PQ bundle")
	}
	bobTok := mintTestSession(mux, publicText(t, bob.PublicKey()))

	badSig := bundle
	badSig.PQPreKeySig = append([]byte(nil), bundle.PQPreKeySig...)
	badSig.PQPreKeySig[0] ^= 0xff
	rec := callMuxSession(mux, http.MethodPut, "/prekeys", mustUploadJSON(t, badSig, opks), "", testBearer, bobTok)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad pq sig status %d %s", rec.Code, rec.Body.String())
	}

	badKey := bundle
	badKey.PQPreKey = append([]byte(nil), bundle.PQPreKey...)
	badKey.PQPreKey[0] ^= 0xff
	rec = callMuxSession(mux, http.MethodPut, "/prekeys", mustUploadJSON(t, badKey, opks), "", testBearer, bobTok)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed pq key status %d %s", rec.Code, rec.Body.String())
	}

	classic := bundle
	classic.PQPreKeyID = 0
	classic.PQPreKey = nil
	classic.PQPreKeySig = nil
	partialBody := PreKeyUpload{
		IdentityKey:     sessionPublicText(classic.IdentityKey),
		IdentitySignKey: encodeRaw(classic.IdentitySignKey),
		SignedPreKeyID:  classic.SignedPreKeyID,
		SignedPreKey:    sessionPublicText(classic.SignedPreKey),
		SignedPreKeySig: encodeRaw(classic.SignedPreKeySig),
		PQPreKeyID:      bundle.PQPreKeyID,
	}
	partialRaw, err := json.Marshal(partialBody)
	if err != nil {
		t.Fatal(err)
	}
	rec = callMuxSession(mux, http.MethodPut, "/prekeys", string(partialRaw), "", testBearer, bobTok)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("partial pq status %d %s", rec.Code, rec.Body.String())
	}

	rec = callMuxSession(mux, http.MethodPut, "/prekeys", mustUploadJSON(t, bundle, opks), "", testBearer, bobTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("good pq upload %d %s", rec.Code, rec.Body.String())
	}
	alice, _ := testSessionIdentity(t)
	aliceTok := mintTestSession(mux, publicText(t, alice.PublicKey()))
	got := callMuxSession(mux, http.MethodGet, "/prekeys/"+publicText(t, bob.PublicKey()), "", "", testBearer, aliceTok)
	if got.Code != http.StatusOK {
		t.Fatalf("fetch %d", got.Code)
	}
	var fetched PreKeyBundleJSON
	if err := json.NewDecoder(got.Body).Decode(&fetched); err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeTestBundle(fetched)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.HasPQPreKey() {
		t.Fatal("fetch dropped PQ prekey")
	}
	if err := session.VerifyBundle(decoded); err != nil {
		t.Fatal(err)
	}
}

func TestPreKeyUploadFitsPQBundleAndOPKs(t *testing.T) {
	_, bobStore := testSessionIdentity(t)
	if _, err := bobStore.RotatePQPreKey(); err != nil {
		t.Fatal(err)
	}
	if err := bobStore.GenerateOneTimePreKeys(100); err != nil {
		t.Fatal(err)
	}
	bundle, opks := mustPublishMaterial(t, bobStore)
	body := mustUploadJSON(t, bundle, opks)
	if len(body) > maxPreKeyUploadBytes {
		t.Fatalf("pq upload %d exceeds %d", len(body), maxPreKeyUploadBytes)
	}
	if len(body) <= DefaultConfig().MaxBodyBytes {
		t.Fatalf("pq upload %d still fits default body cap", len(body))
	}
}

func testSessionIdentity(t *testing.T) (*session.Identity, *session.PreKeyStore) {
	t.Helper()
	id, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	store, err := session.NewPreKeyStore(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	return id, store
}

func mustPublishMaterial(t *testing.T, store *session.PreKeyStore) (session.PreKeyBundle, []session.OneTimePreKey) {
	t.Helper()
	bundle, opks, err := store.PublishMaterial()
	if err != nil {
		t.Fatal(err)
	}
	return bundle, opks
}

func mustUploadJSON(t *testing.T, bundle session.PreKeyBundle, opks []session.OneTimePreKey) string {
	t.Helper()
	body := PreKeyUpload{
		IdentityKey:     sessionPublicText(bundle.IdentityKey),
		IdentitySignKey: encodeRaw(bundle.IdentitySignKey),
		SignedPreKeyID:  bundle.SignedPreKeyID,
		SignedPreKey:    sessionPublicText(bundle.SignedPreKey),
		SignedPreKeySig: encodeRaw(bundle.SignedPreKeySig),
	}
	if bundle.HasPQPreKey() {
		body.PQPreKeyID = bundle.PQPreKeyID
		body.PQPreKey = encodeRaw(bundle.PQPreKey)
		body.PQPreKeySig = encodeRaw(bundle.PQPreKeySig)
	}
	for _, opk := range opks {
		body.OneTimePreKeys = append(body.OneTimePreKeys, OneTimePreKeyJSON{ID: opk.ID, PublicKey: sessionPublicText(opk.PublicKey)})
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func publicText(t *testing.T, raw []byte) string {
	t.Helper()
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return session.PublicText(pub)
}

func decodeTestBundle(got PreKeyBundleJSON) (session.PreKeyBundle, error) {
	ik, err := decodeKey32(got.IdentityKey)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	sign, err := decodeRaw(got.IdentitySignKey, 32)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	spk, err := decodeKey32(got.SignedPreKey)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	sig, err := decodeRaw(got.SignedPreKeySig, 64)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	bundle := session.PreKeyBundle{
		IdentityKey:     ik,
		IdentitySignKey: sign,
		SignedPreKeyID:  got.SignedPreKeyID,
		SignedPreKey:    spk,
		SignedPreKeySig: sig,
	}
	if got.OneTimePreKey != nil {
		pub, err := decodeKey32(got.OneTimePreKey.PublicKey)
		if err != nil {
			return session.PreKeyBundle{}, err
		}
		bundle.OneTimePreKeyID = got.OneTimePreKey.ID
		bundle.OneTimePreKey = pub
	}
	if got.PQPreKeyID != 0 || got.PQPreKey != "" || got.PQPreKeySig != "" {
		pq, err := decodeRaw(got.PQPreKey, pqPreKeyBytes)
		if err != nil {
			return session.PreKeyBundle{}, err
		}
		pqSig, err := decodeRaw(got.PQPreKeySig, pqPreKeySigBytes)
		if err != nil {
			return session.PreKeyBundle{}, err
		}
		bundle.PQPreKeyID = got.PQPreKeyID
		bundle.PQPreKey = pq
		bundle.PQPreKeySig = pqSig
	}
	return bundle, nil
}
