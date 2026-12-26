package session

import (
	"bytes"
	"testing"
)

func TestEnvelopeRoundTripAndPQOffWire(t *testing.T) {
	alice, _, store := identities(t)
	if err := store.GenerateOneTimePreKeys(1); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	pq := bytes.Repeat([]byte{0x5a}, 32)
	initial, aliceR, err := InitiateX3DH(alice, bundle, X3DHOptions{
		FirstPlaintext:   []byte("offline"),
		OptionalPQSecret: pq,
		PQCiphertext:     []byte("kem"),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeInitial(initial)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, pq) {
		t.Fatal("encoded initial carried the PQ shared secret")
	}
	got, err := DecodeInitial(raw)
	if err != nil {
		t.Fatal(err)
	}
	plain, bobR, err := RespondX3DH(store, got, X3DHOptions{OptionalPQSecret: pq})
	if err != nil || string(plain) != "offline" {
		t.Fatalf("respond %q %v", plain, err)
	}
	follow, err := aliceR.Encrypt([]byte("next"))
	if err != nil {
		t.Fatal(err)
	}
	framed, err := EncodeRatchet(follow)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeRatchet(framed)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := bobR.Decrypt(decoded)
	if err != nil || string(opened) != "next" {
		t.Fatalf("follow %q %v", opened, err)
	}
}

func TestPublishMaterialAndSnapshot(t *testing.T) {
	_, bob, store := identities(t)
	if err := store.GenerateOneTimePreKeys(3); err != nil {
		t.Fatal(err)
	}
	bundle, opks, err := store.PublishMaterial()
	if err != nil {
		t.Fatal(err)
	}
	if bundle.HasOneTimePreKey() {
		t.Fatal("publish material included a one-time prekey")
	}
	if err := VerifyPreKeyBundle(bundle); err != nil {
		t.Fatal(err)
	}
	if len(opks) != 3 {
		t.Fatalf("opks %d", len(opks))
	}
	snap, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := RestorePreKeyStore(bob, snap)
	if err != nil {
		t.Fatal(err)
	}
	again, err := restored.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	if again.SignedPreKeyID != bundle.SignedPreKeyID || !bytes.Equal(again.SignedPreKey, bundle.SignedPreKey) {
		t.Fatal("restored signed prekey changed")
	}
}
