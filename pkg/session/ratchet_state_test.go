package session

import "testing"

func TestRatchetMarshalRoundTripDecryptsFollowUp(t *testing.T) {
	alice, _, store := identities(t)
	if err := store.GenerateOneTimePreKeys(1); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	initial, aliceR, err := InitiateX3DH(alice, bundle, X3DHOptions{FirstPlaintext: []byte("hello")})
	if err != nil {
		t.Fatal(err)
	}
	follow, err := aliceR.Encrypt([]byte("later"))
	if err != nil {
		t.Fatal(err)
	}
	plain, bobR, err := RespondX3DH(store, initial, X3DHOptions{})
	if err != nil || string(plain) != "hello" {
		t.Fatalf("respond %q %v", plain, err)
	}
	raw, err := bobR.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := UnmarshalState(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := restored.Decrypt(follow)
	if err != nil || string(got) != "later" {
		t.Fatalf("restored follow-up %q %v", got, err)
	}
}
