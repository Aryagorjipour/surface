package session

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestPublicTextIsUnpaddedBase64URL(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	text := PublicText(priv.PublicKey())
	if len(text) != 43 {
		t.Fatalf("length %d", len(text))
	}
	if strings.ContainsAny(text, "+/=") {
		t.Fatalf("not url-safe: %s", text)
	}
	if _, err := ParsePublic(text); err != nil {
		t.Fatal(err)
	}
	std := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	if _, err := ParsePublic(std); err == nil {
		t.Fatal("accepted padded standard base64")
	}
	if ValidPublic("alice") || ValidPublic(text+"=") {
		t.Fatal("accepted a non-key")
	}
}

func TestChallengeProofRoundTrip(t *testing.T) {
	client, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := NewChallengeNonce()
	if err != nil {
		t.Fatal(err)
	}
	nonceText := base64.RawURLEncoding.EncodeToString(nonce)
	clientPub := PublicText(client.PublicKey())
	serverPub := PublicText(server.PublicKey())
	proof, err := ProveChallenge(client, serverPub, "chal-1", nonceText, clientPub)
	if err != nil {
		t.Fatal(err)
	}
	if !CheckChallenge(server, clientPub, "chal-1", nonceText, proof) {
		t.Fatal("valid proof refused")
	}
	if CheckChallenge(server, clientPub, "chal-1", nonceText, proof+"x") {
		t.Fatal("tampered proof accepted")
	}
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if CheckChallenge(server, PublicText(other.PublicKey()), "chal-1", nonceText, proof) {
		t.Fatal("proof accepted for the wrong client key")
	}
}

func TestMailboxChallengeProofRoundTrip(t *testing.T) {
	mailboxPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := NewChallengeNonce()
	if err != nil {
		t.Fatal(err)
	}
	nonceText := base64.RawURLEncoding.EncodeToString(nonce)
	clientPub := PublicText(mailboxPriv.PublicKey())
	mailboxKey := "x25519:" + base64.StdEncoding.EncodeToString(mailboxPriv.PublicKey().Bytes())
	proof, err := ProveMailboxChallenge(mailboxPriv, PublicText(server.PublicKey()), "chal-1", nonceText, clientPub, mailboxKey)
	if err != nil {
		t.Fatal(err)
	}
	if !CheckMailboxChallenge(server, mailboxPriv.PublicKey(), "chal-1", nonceText, clientPub, mailboxKey, proof) {
		t.Fatal("valid mailbox proof refused")
	}
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if CheckMailboxChallenge(server, other.PublicKey(), "chal-1", nonceText, clientPub, mailboxKey, proof) {
		t.Fatal("mailbox proof accepted for the wrong key")
	}
}
