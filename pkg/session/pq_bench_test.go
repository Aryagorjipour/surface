package session

import (
	"testing"
)

func BenchmarkPQClassicHandshake(b *testing.B) {
	alice, _, store := benchIdentities(b, false)
	bundle, err := store.Bundle()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		initial, _, err := InitiateX3DH(alice, bundle, X3DHOptions{FirstPlaintext: []byte("bench")})
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err := RespondX3DH(store, initial, X3DHOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPQHybridHandshake(b *testing.B) {
	alice, _, store := benchIdentities(b, true)
	bundle, err := store.Bundle()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		initial, _, _, err := InitiatePQXDH(alice, bundle, X3DHOptions{FirstPlaintext: []byte("bench")})
		if err != nil {
			b.Fatal(err)
		}
		if _, _, _, err := RespondPQXDH(store, initial, X3DHOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPQBundleSizes(b *testing.B) {
	_, _, classic := benchIdentities(b, false)
	_, _, hybrid := benchIdentities(b, true)
	classicBundle, err := classic.Bundle()
	if err != nil {
		b.Fatal(err)
	}
	hybridBundle, err := hybrid.Bundle()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = bundleSize(classicBundle)
		_ = bundleSize(hybridBundle)
	}
	b.ReportMetric(float64(bundleSize(classicBundle)), "classic-bundle-B")
	b.ReportMetric(float64(bundleSize(hybridBundle)), "pq-bundle-B")
}

func BenchmarkPQMailboxSeal(b *testing.B) {
	recipient, err := GenerateMailboxHybridKey()
	if err != nil {
		b.Fatal(err)
	}
	pub := recipient.Public()
	plain := []byte("mailbox-line")
	aad := []byte("drop")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		blob, err := SealMailboxHybrid(pub, plain, aad)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := OpenMailboxHybrid(recipient, blob, aad); err != nil {
			b.Fatal(err)
		}
	}
}

func benchIdentities(b *testing.B, pq bool) (*Identity, *Identity, *PreKeyStore) {
	b.Helper()
	alice, err := GenerateIdentity()
	if err != nil {
		b.Fatal(err)
	}
	bob, err := GenerateIdentity()
	if err != nil {
		b.Fatal(err)
	}
	store, err := NewPreKeyStore(bob)
	if err != nil {
		b.Fatal(err)
	}
	if _, err := store.RotateSignedPreKey(); err != nil {
		b.Fatal(err)
	}
	if pq {
		if _, err := store.RotatePQPreKey(); err != nil {
			b.Fatal(err)
		}
	}
	return alice, bob, store
}

func bundleSize(bundle PreKeyBundle) int {
	n := len(bundle.IdentityKey) + len(bundle.IdentitySignKey) + 4 + len(bundle.SignedPreKey) + len(bundle.SignedPreKeySig)
	if bundle.HasOneTimePreKey() {
		n += 4 + len(bundle.OneTimePreKey)
	}
	if bundle.HasPQPreKey() {
		n += 4 + len(bundle.PQPreKey) + len(bundle.PQPreKeySig)
	}
	return n
}
