package connectorclient

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Aryagorjipour/surface/pkg/session"
)

func TestFetchPreKeyBundleRejectsIdentitySubstitution(t *testing.T) {
	alicePriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	store, err := session.NewPreKeyStore(bob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	other, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	target := session.PublicText(mustECDHPub(t, bob.PublicKey()))

	srvAuth := newPOPServer("")
	mux := http.NewServeMux()
	mux.Handle("/auth/", srvAuth)
	mux.HandleFunc("/prekeys/", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(preKeyBundleJSON{
			IdentityKey:     session.PublicText(mustECDHPub(t, other.PublicKey())),
			IdentitySignKey: base64.RawURLEncoding.EncodeToString(bundle.IdentitySignKey),
			SignedPreKeyID:  bundle.SignedPreKeyID,
			SignedPreKey:    session.PublicText(mustECDHPub(t, bundle.SignedPreKey)),
			SignedPreKeySig: base64.RawURLEncoding.EncodeToString(bundle.SignedPreKeySig),
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := New(Config{BaseURL: srv.URL, Identity: alicePriv})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.FetchPreKeyBundle(context.Background(), target); err != ErrForbidden {
		t.Fatalf("substitution err %v", err)
	}
}

func mustECDHPub(t *testing.T, raw []byte) *ecdh.PublicKey {
	t.Helper()
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}
