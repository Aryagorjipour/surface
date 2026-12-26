package session

import (
	"bytes"
	"errors"
	"testing"
)

func TestAsyncOfflineX3DH(t *testing.T) {
	alice, bob, store := identities(t)
	if err := store.GenerateOneTimePreKeys(2); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	if !bundle.HasOneTimePreKey() {
		t.Fatal("expected a one-time prekey")
	}

	initial, aliceR, err := InitiateX3DH(alice, bundle, InitiateOpts{FirstPlaintext: []byte("hello-offline")})
	if err != nil {
		t.Fatal(err)
	}
	follow, err := aliceR.Encrypt([]byte("follow-up"))
	if err != nil {
		t.Fatal(err)
	}

	plain, bobR, err := RespondX3DH(store, initial)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "hello-offline" {
		t.Fatalf("initial %q", plain)
	}
	got, err := bobR.Decrypt(follow)
	if err != nil || string(got) != "follow-up" {
		t.Fatalf("follow-up %q %v", got, err)
	}
	reply, err := bobR.Encrypt([]byte("bob-online"))
	if err != nil {
		t.Fatal(err)
	}
	got, err = aliceR.Decrypt(reply)
	if err != nil || string(got) != "bob-online" {
		t.Fatalf("reply %q %v", got, err)
	}
	_ = bob
}

func TestOneTimePreKeySingleUseAndBadSignature(t *testing.T) {
	alice, _, store := identities(t)
	if err := store.GenerateOneTimePreKeys(1); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	initial, _, err := InitiateX3DH(alice, bundle, InitiateOpts{FirstPlaintext: []byte("once")})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = RespondX3DH(store, initial); err != nil {
		t.Fatal(err)
	}
	if _, _, err = RespondX3DH(store, initial); !errors.Is(err, ErrOneTimePreKeyReused) {
		t.Fatalf("reuse err %v", err)
	}

	other, _, otherStore := identities(t)
	if err := otherStore.GenerateOneTimePreKeys(1); err != nil {
		t.Fatal(err)
	}
	bad, err := otherStore.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bad.SignedPreKeySig[0] ^= 0xff
	if _, _, err = InitiateX3DH(other, bad, InitiateOpts{FirstPlaintext: []byte("nope")}); !errors.Is(err, ErrInvalidPreKeySignature) {
		t.Fatalf("bad sig err %v", err)
	}

	unknown := *initial
	unknown.OneTimePreKeyID = 99
	freshAlice, _, freshStore := identities(t)
	if err := freshStore.GenerateOneTimePreKeys(1); err != nil {
		t.Fatal(err)
	}
	freshBundle, err := freshStore.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	freshMsg, _, err := InitiateX3DH(freshAlice, freshBundle, InitiateOpts{FirstPlaintext: []byte("id")})
	if err != nil {
		t.Fatal(err)
	}
	freshMsg.OneTimePreKeyID = 99
	if _, _, err = RespondX3DH(freshStore, freshMsg); !errors.Is(err, ErrUnknownPreKey) {
		t.Fatalf("unknown opk err %v", err)
	}
}

func TestX3DHWithoutOneTimePreKey(t *testing.T) {
	alice, _, store := identities(t)
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	if bundle.HasOneTimePreKey() {
		t.Fatal("unexpected one-time prekey")
	}
	initial, aliceR, err := InitiateX3DH(alice, bundle, InitiateOpts{FirstPlaintext: []byte("no-opk")})
	if err != nil {
		t.Fatal(err)
	}
	plain, bobR, err := RespondX3DH(store, initial)
	if err != nil || string(plain) != "no-opk" {
		t.Fatalf("respond %q %v", plain, err)
	}
	reply, err := bobR.Encrypt([]byte("ack"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := aliceR.Decrypt(reply)
	if err != nil || string(got) != "ack" {
		t.Fatalf("ack %q %v", got, err)
	}
}

func TestOptionalPQSecretRoundTrip(t *testing.T) {
	alice, _, store := identities(t)
	if err := store.GenerateOneTimePreKeys(1); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	pq := bytes.Repeat([]byte{0x5a}, 32)
	initial, aliceR, err := InitiateX3DH(alice, bundle, InitiateOpts{
		FirstPlaintext:   []byte("pq-slot"),
		OptionalPQSecret: pq,
	})
	if err != nil {
		t.Fatal(err)
	}
	plain, bobR, err := RespondX3DH(store, initial)
	if err != nil || string(plain) != "pq-slot" {
		t.Fatalf("pq respond %q %v", plain, err)
	}
	reply, err := bobR.Encrypt([]byte("pq-ack"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := aliceR.Decrypt(reply)
	if err != nil || string(got) != "pq-ack" {
		t.Fatalf("pq ack %q %v", got, err)
	}

	alice2, _, store2 := identities(t)
	if err := store2.GenerateOneTimePreKeys(1); err != nil {
		t.Fatal(err)
	}
	bundle2, err := store2.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	initial2, _, err := InitiateX3DH(alice2, bundle2, InitiateOpts{
		FirstPlaintext:   []byte("pq-slot"),
		OptionalPQSecret: pq,
	})
	if err != nil {
		t.Fatal(err)
	}
	initial2.OptionalPQSecret = nil
	if _, _, err = RespondX3DH(store2, initial2); err == nil {
		t.Fatal("responder opened a message after dropping the PQ slot")
	}
}

func TestOptionalPQSecretChangesSharedSecret(t *testing.T) {
	dh1 := bytes.Repeat([]byte{0x11}, 32)
	dh2 := bytes.Repeat([]byte{0x22}, 32)
	dh3 := bytes.Repeat([]byte{0x33}, 32)
	classic, err := deriveX3DHSecret(dh1, dh2, dh3, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := deriveX3DHSecret(dh1, dh2, dh3, nil, bytes.Repeat([]byte{0x44}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(classic, pq) {
		t.Fatal("pq slot did not change the shared secret")
	}
}

func identities(t *testing.T) (*Identity, *Identity, *PreKeyStore) {
	t.Helper()
	alice, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewPreKeyStore(bob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	return alice, bob, store
}
