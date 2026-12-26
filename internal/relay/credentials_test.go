package relay

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
)

func testPub(t *testing.T) string {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return session.PublicText(priv.PublicKey())
}

func TestIssueAndVerifyCredentials(t *testing.T) {
	pub := testPub(t)
	now := time.Unix(1_800_000_000, 0)
	creds, err := IssueCredentials("secret", pub, 5*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	got, exp, err := VerifyCredentials("secret", creds.Username, creds.Password, now)
	if err != nil {
		t.Fatal(err)
	}
	if got != pub {
		t.Fatalf("pubkey %s", got)
	}
	if !exp.Equal(creds.ExpiresAt) {
		t.Fatalf("expiry %v", exp)
	}
}

func TestVerifyRejectsExpiredMalformedAndForged(t *testing.T) {
	pub := testPub(t)
	now := time.Unix(1_800_000_000, 0)
	creds, err := IssueCredentials("secret", pub, time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyCredentials("secret", creds.Username, creds.Password, now.Add(2*time.Minute)); err != ErrExpiredCredential {
		t.Fatalf("expired: %v", err)
	}
	if _, _, err := VerifyCredentials("secret", creds.Username, "aaaa", now); err != ErrForgedCredential {
		t.Fatalf("forged: %v", err)
	}
	if _, _, err := VerifyCredentials("secret", "not-a-user", creds.Password, now); err != ErrInvalidCredential {
		t.Fatalf("malformed: %v", err)
	}
	if _, _, err := VerifyCredentials("secret", creds.Username[:10]+":alice", creds.Password, now); err != ErrInvalidCredential {
		t.Fatalf("bad pubkey: %v", err)
	}
	if _, err := IssueCredentials("secret", "alice", time.Minute, now); err != ErrInvalidCredential {
		t.Fatalf("issue bad pubkey: %v", err)
	}
}
