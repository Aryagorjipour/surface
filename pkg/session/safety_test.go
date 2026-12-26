package session

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"strings"
	"testing"
)

func TestSafetyNumberSymmetricAndSensitive(t *testing.T) {
	for i := 0; i < 8; i++ {
		a := mustPub(t)
		b := mustPub(t)
		left, err := SafetyNumber(a, b)
		if err != nil {
			t.Fatal(err)
		}
		right, err := SafetyNumber(b, a)
		if err != nil {
			t.Fatal(err)
		}
		if left.Display != right.Display || !bytes.Equal(left.QRPayload, right.QRPayload) {
			t.Fatalf("asymmetric safety number %q vs %q", left.Display, right.Display)
		}
		if got := strings.Fields(left.Display); len(got) != 12 {
			t.Fatalf("groups %d", len(got))
		}
		for _, group := range strings.Fields(left.Display) {
			if len(group) != 5 {
				t.Fatalf("group %q", group)
			}
		}
		changedA, err := SafetyNumber(mustPub(t), b)
		if err != nil {
			t.Fatal(err)
		}
		changedB, err := SafetyNumber(a, mustPub(t))
		if err != nil {
			t.Fatal(err)
		}
		if changedA.Display == left.Display || changedB.Display == left.Display {
			t.Fatal("identity change kept the safety number")
		}
	}
	if _, err := SafetyNumber([]byte{1, 2, 3}, mustPub(t)); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := SafetyNumber(mustPub(t), bytes.Repeat([]byte{1}, 31)); err == nil {
		t.Fatal("short peer key accepted")
	}
}

func mustPub(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv.PublicKey().Bytes()
}
