package session

import (
	"bytes"
	"errors"
	"testing"
)

func TestPostCompromiseSecurity(t *testing.T) {
	aliceR, bobR := establishedRatchets(t)
	first, err := aliceR.Encrypt([]byte("before-leak"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bobR.Decrypt(first); err != nil {
		t.Fatal(err)
	}

	aliceR.mu.Lock()
	leakedCKS := append([]byte(nil), aliceR.cks...)
	leakedState := aliceR.cloneLocked()
	aliceR.mu.Unlock()

	reply, err := bobR.Encrypt([]byte("bob-ratchet"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aliceR.Decrypt(reply); err != nil {
		t.Fatal(err)
	}
	after, err := aliceR.Encrypt([]byte("after-ratchet"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := bobR.Decrypt(after)
	if err != nil || string(got) != "after-ratchet" {
		t.Fatalf("honest decrypt %q %v", got, err)
	}

	if _, err := leakedState.Decrypt(after); err == nil {
		t.Fatal("leaked ratchet state opened a post-ratchet message")
	}
	if openWithChain(leakedCKS, after) {
		t.Fatal("leaked chain key opened a post-ratchet message")
	}
}

func TestOutOfOrderAndSkipBound(t *testing.T) {
	aliceR, bobR := establishedRatchetsWithSkip(t, 4)

	early := make([]RatchetMessage, 3)
	for i := 0; i < 3; i++ {
		msg, err := aliceR.Encrypt([]byte{byte('a' + i)})
		if err != nil {
			t.Fatal(err)
		}
		early[i] = msg
	}
	got, err := bobR.Decrypt(early[2])
	if err != nil || string(got) != "c" {
		t.Fatalf("out of order %q %v", got, err)
	}
	got, err = bobR.Decrypt(early[0])
	if err != nil || string(got) != "a" {
		t.Fatalf("skipped first %q %v", got, err)
	}
	if _, err := bobR.Decrypt(early[0]); err == nil {
		t.Fatal("replayed skipped message opened")
	}
	got, err = bobR.Decrypt(early[1])
	if err != nil || string(got) != "b" {
		t.Fatalf("middle %q %v", got, err)
	}

	held := make([]RatchetMessage, 2)
	for i := 0; i < 2; i++ {
		msg, err := aliceR.Encrypt([]byte{byte('x' + i)})
		if err != nil {
			t.Fatal(err)
		}
		held[i] = msg
	}
	var jump RatchetMessage
	for i := 0; i < 6; i++ {
		msg, err := aliceR.Encrypt([]byte("gap"))
		if err != nil {
			t.Fatal(err)
		}
		jump = msg
	}
	if _, err := bobR.Decrypt(jump); !errors.Is(err, ErrMaxSkipExceeded) {
		t.Fatalf("jump err %v", err)
	}
	got, err = bobR.Decrypt(held[0])
	if err != nil || string(got) != "x" {
		t.Fatalf("healthy after bound %q %v", got, err)
	}
	got, err = bobR.Decrypt(held[1])
	if err != nil || string(got) != "y" {
		t.Fatalf("next after bound %q %v", got, err)
	}
}

func establishedRatchets(t *testing.T) (*Ratchet, *Ratchet) {
	t.Helper()
	return establishedRatchetsWithSkip(t, 0)
}

func establishedRatchetsWithSkip(t *testing.T, maxSkip int) (*Ratchet, *Ratchet) {
	t.Helper()
	alice, _, store := identities(t)
	if err := store.GenerateOneTimePreKeys(1); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	initial, aliceR, err := InitiateX3DH(alice, bundle, InitiateOpts{
		FirstPlaintext: []byte("init"),
		MaxSkip:        maxSkip,
	})
	if err != nil {
		t.Fatal(err)
	}
	plain, bobR, err := RespondX3DH(store, initial)
	if err != nil || string(plain) != "init" {
		t.Fatalf("init %q %v", plain, err)
	}
	if maxSkip > 0 {
		bobR.maxSkip = maxSkip
		aliceR.maxSkip = maxSkip
	}
	reply, err := bobR.Encrypt([]byte("bob-ready"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aliceR.Decrypt(reply); err != nil {
		t.Fatal(err)
	}
	return aliceR, bobR
}

func openWithChain(chainKey []byte, msg RatchetMessage) bool {
	if len(chainKey) != 32 {
		return false
	}
	mk, _ := kdfCK(chainKey)
	defer clear(mk)
	_, err := openRatchet(mk, msg.Ciphertext, msg.Header.Canonical())
	return err == nil
}

func TestRatchetRejectsTamperedHeader(t *testing.T) {
	aliceR, bobR := establishedRatchets(t)
	msg, err := aliceR.Encrypt([]byte("bound"))
	if err != nil {
		t.Fatal(err)
	}
	bad := msg
	bad.Header.N ^= 1
	if _, err := bobR.Decrypt(bad); err == nil {
		t.Fatal("tampered header opened")
	}
	got, err := bobR.Decrypt(msg)
	if err != nil || string(got) != "bound" {
		t.Fatalf("valid after tamper %q %v", got, err)
	}
	if bytes.Contains(msg.Ciphertext, []byte("bound")) {
		t.Fatal("ciphertext contains plaintext")
	}
}
