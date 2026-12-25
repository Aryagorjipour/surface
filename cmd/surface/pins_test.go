package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Aryagorjipour/surface/internal/session"
)

func testPublic(t *testing.T) string {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return session.PublicText(priv.PublicKey())
}

func testPinApp(t *testing.T) *app {
	t.Helper()
	return &app{
		myKey:    "alice",
		pinsRoot: t.TempDir(),
		out:      &lockedBuffer{},
	}
}

func TestFingerprintDeterministic(t *testing.T) {
	key := testPublic(t)
	first, err := fingerprintOf(key)
	if err != nil {
		t.Fatal(err)
	}
	second, err := fingerprintOf(key)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("fingerprint changed: %q %q", first, second)
	}
	parts := strings.Split(first, " ")
	if len(parts) != 8 {
		t.Fatalf("groups %q", first)
	}
	for _, part := range parts {
		if len(part) != 4 {
			t.Fatalf("group %q in %q", part, first)
		}
	}
	other, err := fingerprintOf(testPublic(t))
	if err != nil {
		t.Fatal(err)
	}
	if other == first {
		t.Fatal("distinct keys shared a fingerprint")
	}
}

func TestFirstUsePinPersistsAcrossReload(t *testing.T) {
	a := testPinApp(t)
	key := testPublic(t)
	if err := a.bindLabel("bob", key); err != nil {
		t.Fatal(err)
	}
	path, err := pinsPath(a.pinsRoot, a.myKey)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dir.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", dir.Mode().Perm())
	}

	reloaded := &app{myKey: "alice", pinsRoot: a.pinsRoot}
	if err := reloaded.loadPins(); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.resolvePeer("bob"); got != key {
		t.Fatalf("reloaded label %s", got)
	}
	if err := reloaded.checkPeerPin("bob", key); err != nil {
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
	if doc.Labels["bob"] != key {
		t.Fatalf("doc %+v", doc)
	}
}

func TestPeerKeyChangeRequiresExplicitTrust(t *testing.T) {
	a := testPinApp(t)
	oldKey := testPublic(t)
	newKey := testPublic(t)
	if err := a.handleLine("label bob " + oldKey); err != nil {
		t.Fatal(err)
	}
	text := captureStdout(t, func() {
		if err := a.handleLine("label bob " + newKey); err != nil {
			t.Fatal(err)
		}
	})
	oldPrint, err := fingerprintOf(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	newPrint, err := fingerprintOf(newKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"WARNING: peer identity key changed for bob",
		"pinned fingerprint: " + oldPrint,
		"presented fingerprint: " + newPrint,
		"the pinned key was not updated",
		"type trust bob to accept the new key",
		"label error: peer identity key changed",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in %q", want, text)
		}
	}
	if got := a.resolvePeer("bob"); got != oldKey {
		t.Fatalf("pin overwritten: %s", got)
	}

	if err := a.handleLine("trust bob"); err != nil {
		t.Fatal(err)
	}
	if got := a.resolvePeer("bob"); got != newKey {
		t.Fatalf("trusted pin %s", got)
	}
	reloaded := &app{myKey: "alice", pinsRoot: a.pinsRoot}
	if err := reloaded.loadPins(); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.resolvePeer("bob"); got != newKey {
		t.Fatalf("reloaded trusted pin %s", got)
	}
}

func TestLookupRefusesChangedPeerIdentity(t *testing.T) {
	oldKey := testPublic(t)
	newKey := testPublic(t)
	var identity string
	identity = oldKey
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replyMockAuth(w, r) {
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/peers/") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"key":"` + oldKey + `","identity":"` + identity + `","address":"127.0.0.1:9001","state":"available"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := testPinApp(t)
	a.base = srv.URL
	a.token = "dev"
	a.identity = priv
	if err := a.bindLabel("bob", oldKey); err != nil {
		t.Fatal(err)
	}
	if _, err := a.lookup("bob"); err != nil {
		t.Fatal(err)
	}

	identity = newKey
	var lookupErr error
	out := captureStdout(t, func() {
		_, lookupErr = a.lookup("bob")
	})
	if lookupErr == nil || lookupErr != errKeyChanged {
		t.Fatalf("lookup: %v", lookupErr)
	}
	if got := a.resolvePeer("bob"); got != oldKey {
		t.Fatalf("lookup overwrote pin %s", got)
	}
	if !strings.Contains(out, "WARNING: peer identity key changed for bob") {
		t.Fatalf("warning %q", out)
	}

	connectOut := captureStdout(t, func() {
		if err := a.handleLine("connect bob"); err != nil {
			t.Fatal(err)
		}
	})
	if strings.Contains(connectOut, "request created:") || strings.Contains(a.out.(*lockedBuffer).String(), "request created:") {
		t.Fatal("connect proceeded after key change")
	}

	if err := a.acceptPin("bob"); err != nil {
		t.Fatal(err)
	}
	if got := a.resolvePeer("bob"); got != newKey {
		t.Fatalf("accepted pin %s", got)
	}
}
