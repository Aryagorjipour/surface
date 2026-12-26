package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Aryagorjipour/surface/pkg/session"
)

func TestSafetyNumberVerifyPersistsAndClearsOnKeyChange(t *testing.T) {
	alice, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bob := testPublic(t)
	a := testPinApp(t)
	a.identity = alice
	if err := a.bindLabel("bob", bob); err != nil {
		t.Fatal(err)
	}
	fp, key, verified, err := a.safetyFor("bob")
	if err != nil {
		t.Fatal(err)
	}
	if verified {
		t.Fatal("fresh peer already verified")
	}
	if key != bob {
		t.Fatalf("peer %s", key)
	}
	peer, err := session.ParsePublic(bob)
	if err != nil {
		t.Fatal(err)
	}
	other, err := session.SafetyNumber(alice.PublicKey().Bytes(), peer.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if fp.Display != other.Display {
		t.Fatal("safety number mismatch")
	}
	if err := a.markSafetyVerified("bob"); err != nil {
		t.Fatal(err)
	}

	reloaded := testPinApp(t)
	reloaded.pinsRoot = a.pinsRoot
	reloaded.identity = alice
	if err := reloaded.loadPins(); err != nil {
		t.Fatal(err)
	}
	_, _, verified, err = reloaded.safetyFor("bob")
	if err != nil {
		t.Fatal(err)
	}
	if !verified {
		t.Fatal("verified state did not persist")
	}

	path, err := pinsPath(a.pinsRoot, a.myKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc pinDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Verified[bob].SafetyNumber != fp.Display || doc.Verified[bob].VerifiedAt == "" {
		t.Fatalf("stored verified %+v", doc.Verified[bob])
	}

	newKey := testPublic(t)
	text := captureStdout(t, func() {
		if err := a.handleLine("label bob " + newKey); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(text, "WARNING: peer identity key changed for bob") {
		t.Fatalf("missing key-change warning: %q", text)
	}
	if !strings.Contains(text, "safety number verification was cleared") {
		t.Fatalf("missing verified-state warning: %q", text)
	}
	if a.safetyVerified(bob, fp.Display) {
		t.Fatal("verified state survived key change")
	}
}
