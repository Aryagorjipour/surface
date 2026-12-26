package session

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestPQXDHRoundTrip(t *testing.T) {
	alice, _, store := pqIdentities(t)
	if err := store.GenerateOneTimePreKeys(1); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	if !bundle.HasPQPreKey() {
		t.Fatal("expected a signed ML-KEM-1024 prekey")
	}
	if err := VerifyBundle(bundle); err != nil {
		t.Fatal(err)
	}
	initial, aliceR, neg, err := InitiatePQXDH(alice, bundle, X3DHOptions{FirstPlaintext: []byte("pq-hello")})
	if err != nil {
		t.Fatal(err)
	}
	if !neg.UsedPQ || neg.DowngradedToClassic || neg.Warning != "" {
		t.Fatalf("negotiation %+v", neg)
	}
	if initial.PQPreKeyID != bundle.PQPreKeyID || len(initial.PQCiphertext) != pqCiphertextSize {
		t.Fatal("initial message missing PQ prekey id or ciphertext")
	}
	plain, bobR, rneg, err := RespondPQXDH(store, initial, X3DHOptions{})
	if err != nil || string(plain) != "pq-hello" {
		t.Fatalf("respond %q %v", plain, err)
	}
	if !rneg.UsedPQ {
		t.Fatal("responder did not report PQ")
	}
	reply, err := bobR.Encrypt([]byte("pq-ack"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := aliceR.Decrypt(reply)
	if err != nil || string(got) != "pq-ack" {
		t.Fatalf("ack %q %v", got, err)
	}
}

func TestPQXDHDualPrimitiveDependency(t *testing.T) {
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
	if _, err := store.RotatePQPreKey(); err != nil {
		t.Fatal(err)
	}
	if err := store.GenerateOneTimePreKeys(1); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := mlkem.NewEncapsulationKey1024(bundle.PQPreKey)
	if err != nil {
		t.Fatal(err)
	}
	pqSecret, pqCT := ek.Encapsulate()
	dh1, dh2, dh3, dh4, err := x3dhSharedSecretsAlice(alice.priv, eph, bundle)
	if err != nil {
		t.Fatal(err)
	}
	base, err := derivePQXDHSecret(dh1, dh2, dh3, dh4, pqSecret)
	if err != nil {
		t.Fatal(err)
	}
	mutDH := append([]byte(nil), dh1...)
	mutDH[0] ^= 0x01
	changedX, err := derivePQXDHSecret(mutDH, dh2, dh3, dh4, pqSecret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(base, changedX) {
		t.Fatal("mutating the X25519 shared secret did not change the session key")
	}
	mutPQ := append([]byte(nil), pqSecret...)
	mutPQ[0] ^= 0x01
	changedPQ, err := derivePQXDHSecret(dh1, dh2, dh3, dh4, mutPQ)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(base, changedPQ) {
		t.Fatal("mutating the ML-KEM shared secret did not change the session key")
	}
	_ = pqCT
}

func TestTamperedPQCiphertextLeavesOPKUnused(t *testing.T) {
	alice, _, store := pqIdentities(t)
	if err := store.GenerateOneTimePreKeys(1); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bad, _, _, err := InitiatePQXDH(alice, bundle, X3DHOptions{FirstPlaintext: []byte("tamper")})
	if err != nil {
		t.Fatal(err)
	}
	bad.PQCiphertext[0] ^= 0x01
	if _, _, _, err = RespondPQXDH(store, bad, X3DHOptions{}); err == nil {
		t.Fatal("tampered ML-KEM ciphertext opened")
	}
	good, _, _, err := InitiatePQXDH(alice, bundle, X3DHOptions{FirstPlaintext: []byte("retry")})
	if err != nil {
		t.Fatal(err)
	}
	if good.OneTimePreKeyID != bundle.OneTimePreKeyID {
		t.Fatal("retry used a different one-time prekey")
	}
	plain, _, _, err := RespondPQXDH(store, good, X3DHOptions{})
	if err != nil || string(plain) != "retry" {
		t.Fatalf("opk after tampered pq ciphertext %q %v", plain, err)
	}
}

func TestInvalidPQPreKeySignatureAndMalformedKey(t *testing.T) {
	alice, _, store := pqIdentities(t)
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	badSig := bundle
	badSig.PQPreKeySig = append([]byte(nil), bundle.PQPreKeySig...)
	badSig.PQPreKeySig[0] ^= 0xff
	if err := VerifyBundle(badSig); !errors.Is(err, ErrInvalidPQPreKeySignature) {
		t.Fatalf("bad pq sig %v", err)
	}
	if _, _, _, err := InitiatePQXDH(alice, badSig, X3DHOptions{FirstPlaintext: []byte("nope")}); !errors.Is(err, ErrInvalidPQPreKeySignature) {
		t.Fatalf("initiate bad pq sig %v", err)
	}

	badKey := bundle
	badKey.PQPreKey = append([]byte(nil), bundle.PQPreKey...)
	badKey.PQPreKey[0] ^= 0xff
	if err := VerifyBundle(badKey); !errors.Is(err, ErrInvalidPQPreKey) && !errors.Is(err, ErrInvalidPQPreKeySignature) {
		t.Fatalf("malformed pq key %v", err)
	}
	short := bundle
	short.PQPreKey = bundle.PQPreKey[:16]
	if err := VerifyBundle(short); !errors.Is(err, ErrInvalidPQPreKey) {
		t.Fatalf("short pq key %v", err)
	}
}

func TestPQNegotiationRejectsClassicByDefault(t *testing.T) {
	alice, _, store := identities(t)
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	if bundle.HasPQPreKey() {
		t.Fatal("classic store published a PQ prekey")
	}
	if _, _, _, err := InitiatePQXDH(alice, bundle, X3DHOptions{FirstPlaintext: []byte("classic")}); !errors.Is(err, ErrPQRequired) {
		t.Fatalf("default classic bundle err %v", err)
	}
	msg, _, neg, err := InitiatePQXDH(alice, bundle, X3DHOptions{
		FirstPlaintext:       []byte("fallback"),
		AllowClassicFallback: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !neg.DowngradedToClassic || neg.Warning == "" || neg.UsedPQ {
		t.Fatalf("fallback negotiation %+v", neg)
	}
	plain, _, rneg, err := RespondPQXDH(store, msg, X3DHOptions{AllowClassicFallback: true})
	if err != nil || string(plain) != "fallback" {
		t.Fatalf("fallback respond %q %v", plain, err)
	}
	if !rneg.DowngradedToClassic || rneg.Warning != ClassicInboundFallbackWarning {
		t.Fatalf("responder fallback %+v", rneg)
	}
	if _, _, _, err := RespondPQXDH(store, msg, X3DHOptions{}); !errors.Is(err, ErrPQRequired) {
		t.Fatalf("strict responder accepted classic initial %v", err)
	}
}

func TestRestoreLegacyS09SnapshotWithoutPQ(t *testing.T) {
	_, bob, store := identities(t)
	if err := store.GenerateOneTimePreKeys(2); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	if bundle.HasPQPreKey() {
		t.Fatal("classic store published a PQ prekey")
	}
	snap, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("current_pq")) || bytes.Contains(raw, []byte("pq_signed")) {
		t.Fatalf("legacy snapshot carried PQ fields: %s", raw)
	}
	var legacy PreKeySnapshot
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	restored, err := RestorePreKeyStore(bob, legacy)
	if err != nil {
		t.Fatal(err)
	}
	again, err := restored.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	if again.SignedPreKeyID != bundle.SignedPreKeyID || !bytes.Equal(again.SignedPreKey, bundle.SignedPreKey) {
		t.Fatal("legacy restore changed the signed prekey")
	}
	if again.HasPQPreKey() {
		t.Fatal("legacy restore invented a PQ prekey")
	}
}

func TestPQSnapshotRoundTrip(t *testing.T) {
	_, bob, store := pqIdentities(t)
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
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
	if again.PQPreKeyID != bundle.PQPreKeyID || !bytes.Equal(again.PQPreKey, bundle.PQPreKey) {
		t.Fatal("restored PQ prekey changed")
	}
}

func TestPQEnvelopeRoundTripAndClassicV1(t *testing.T) {
	alice, _, store := pqIdentities(t)
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	initial, _, _, err := InitiatePQXDH(alice, bundle, X3DHOptions{FirstPlaintext: []byte("env")})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeInitial(initial)
	if err != nil {
		t.Fatal(err)
	}
	if raw[2] != envelopeVersionPQ {
		t.Fatalf("pq envelope version %d", raw[2])
	}
	got, err := DecodeInitial(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.PQPreKeyID != initial.PQPreKeyID || !bytes.Equal(got.PQCiphertext, initial.PQCiphertext) {
		t.Fatal("decoded PQ fields changed")
	}
	plain, _, _, err := RespondPQXDH(store, got, X3DHOptions{})
	if err != nil || string(plain) != "env" {
		t.Fatalf("decoded respond %q %v", plain, err)
	}

	classicAlice, _, classicStore := identities(t)
	classicBundle, err := classicStore.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	classicMsg, _, err := InitiateX3DH(classicAlice, classicBundle, X3DHOptions{FirstPlaintext: []byte("v1")})
	if err != nil {
		t.Fatal(err)
	}
	classicRaw, err := EncodeInitial(classicMsg)
	if err != nil {
		t.Fatal(err)
	}
	if classicRaw[2] != envelopeVersion {
		t.Fatalf("classic envelope version %d", classicRaw[2])
	}
	decoded, err := DecodeInitial(classicRaw)
	if err != nil {
		t.Fatal(err)
	}
	opened, _, err := RespondX3DH(classicStore, decoded, X3DHOptions{})
	if err != nil || string(opened) != "v1" {
		t.Fatalf("classic v1 %q %v", opened, err)
	}
}

func TestPQXDHDeterministicSizesAndStdlibOnly(t *testing.T) {
	seed := bytes.Repeat([]byte{0x11}, mlkem.SeedSize)
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatal(err)
	}
	ek := dk.EncapsulationKey().Bytes()
	if len(ek) != pqPreKeySize {
		t.Fatalf("encapsulation key size %d", len(ek))
	}
	if _, err := mlkem.NewEncapsulationKey1024(ek); err != nil {
		t.Fatal(err)
	}
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(string(mod))
	for _, banned := range []string{"circl", "kyber", "cloudflare/circl", "pqcrypto", "liboqs"} {
		if strings.Contains(text, banned) {
			t.Fatalf("go.mod mentions third-party PQ library %q", banned)
		}
	}
}

func pqIdentities(t *testing.T) (*Identity, *Identity, *PreKeyStore) {
	t.Helper()
	alice, bob, store := identities(t)
	if _, err := store.RotatePQPreKey(); err != nil {
		t.Fatal(err)
	}
	return alice, bob, store
}
