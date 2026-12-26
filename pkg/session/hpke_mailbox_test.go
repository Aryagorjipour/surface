package session

import (
	"bytes"
	"crypto/hpke"
	"testing"
)

func TestHybridHPKEMailboxRoundTrip(t *testing.T) {
	recipient, err := GenerateMailboxHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("drop-id")
	plain := []byte("offline-line")
	blob, err := SealMailboxHybrid(recipient.Public(), plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenMailboxHybrid(recipient, blob, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open %q %v", got, err)
	}
}

func TestHybridHPKEMailboxRejectsTamperWrongKeyAndAAD(t *testing.T) {
	recipient, err := GenerateMailboxHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateMailboxHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("context-a")
	blob, err := SealMailboxHybrid(recipient.Public(), []byte("secret"), aad)
	if err != nil {
		t.Fatal(err)
	}

	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := OpenMailboxHybrid(recipient, tampered, aad); err == nil {
		t.Fatal("tampered ciphertext opened")
	}
	if _, err := OpenMailboxHybrid(other, blob, aad); err == nil {
		t.Fatal("wrong recipient opened the blob")
	}
	if _, err := OpenMailboxHybrid(recipient, blob, []byte("context-b")); err == nil {
		t.Fatal("wrong aad opened the blob")
	}

	xOnly := recipient.Public()
	xOnly.MLKEM = other.Public().MLKEM
	if _, err := SealMailboxHybrid(xOnly, []byte("secret"), aad); err != nil {
		t.Fatal(err)
	}
	mixed, err := SealMailboxHybrid(recipient.Public(), []byte("secret"), aad)
	if err != nil {
		t.Fatal(err)
	}
	stripped := *recipient
	stripped.mlkem = other.mlkem
	if _, err := OpenMailboxHybrid(&stripped, mixed, aad); err == nil {
		t.Fatal("opening with only the X25519 key succeeded")
	}
}

func TestHybridHPKEMailboxRequiresBothPrivateKeysAndIntactEncaps(t *testing.T) {
	recipient, err := GenerateMailboxHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateMailboxHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("drop-id")
	blob, err := SealMailboxHybrid(recipient.Public(), []byte("secret"), aad)
	if err != nil {
		t.Fatal(err)
	}

	wrongX := *recipient
	wrongX.x25519 = other.x25519
	if _, err := OpenMailboxHybrid(&wrongX, blob, aad); err == nil {
		t.Fatal("wrong X25519 private key opened the blob")
	}
	wrongPQ := *recipient
	wrongPQ.mlkem = other.mlkem
	if _, err := OpenMailboxHybrid(&wrongPQ, blob, aad); err == nil {
		t.Fatal("wrong ML-KEM private key opened the blob")
	}

	outerTamper := append([]byte(nil), blob...)
	if len(outerTamper) < 2+mailboxX25519Size {
		t.Fatal("hybrid blob too short")
	}
	outerTamper[1] ^= 0x01
	if _, err := OpenMailboxHybrid(recipient, outerTamper, aad); err == nil {
		t.Fatal("tampered outer encapsulated key opened")
	}

	info, _, xPub, err := mailboxHybridSuite(recipient.Public())
	if err != nil {
		t.Fatal(err)
	}
	xPriv, err := hpke.NewDHKEMPrivateKey(recipient.x25519)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := hpkeOpen(xPriv, mailboxX25519Size, info, aad, blob[1:])
	if err != nil {
		t.Fatal(err)
	}
	if len(inner) < 1 {
		t.Fatal("inner blob empty")
	}
	inner[0] ^= 0x01
	resealed, err := hpkeSeal(xPub, info, aad, inner)
	if err != nil {
		t.Fatal(err)
	}
	outer := append([]byte{mailboxHybridVersion}, resealed...)
	if _, err := OpenMailboxHybrid(recipient, outer, aad); err == nil {
		t.Fatal("tampered inner encapsulated key opened")
	}
}
