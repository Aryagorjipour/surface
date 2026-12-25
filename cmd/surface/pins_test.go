package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/internal/session"
	tea "github.com/charmbracelet/bubbletea"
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
		"pinned fingerprint:",
		oldPrint,
		"presented fingerprint:",
		newPrint,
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

func TestMalformedPinsFileIsRejected(t *testing.T) {
	a := testPinApp(t)
	key := testPublic(t)
	if err := a.bindLabel("bob", key); err != nil {
		t.Fatal(err)
	}
	path, err := pinsPath(a.pinsRoot, a.myKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"version":1,"keys":["not-a-key"],"labels":{"bob":"`+key+`"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded := &app{myKey: "alice", pinsRoot: a.pinsRoot}
	if err := reloaded.loadPins(); err != errPinsFile {
		t.Fatalf("load: %v", err)
	}
	if got := reloaded.resolvePeer("bob"); got == key {
		t.Fatal("malformed pins fell back to first use")
	}

	if err := os.WriteFile(path, []byte(`{"version":1,"keys":["`+key+`"],"labels":{"bob":"nope"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	again := &app{myKey: "alice", pinsRoot: a.pinsRoot}
	if err := again.loadPins(); err != errPinsFile {
		t.Fatalf("label load: %v", err)
	}
}

func TestDeskKeyChangeWarningStaysInLog(t *testing.T) {
	a := testPinApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.ctx = ctx
	a.deskCh = make(chan tea.Msg, 16)
	oldKey := testPublic(t)
	newKey := testPublic(t)
	if err := a.bindLabel("bob", oldKey); err != nil {
		t.Fatal(err)
	}
	if err := a.checkPeerPin("bob", newKey); err != errKeyChanged {
		t.Fatalf("check: %v", err)
	}
	s := newScreen(a)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		select {
		case msg := <-a.deskCh:
			s, _, _ = applyNote(s, msg.(note))
		default:
			time.Sleep(5 * time.Millisecond)
		}
		joined := strings.Join(s.lines, "\n")
		oldPrint, _ := fingerprintOf(oldKey)
		newPrint, _ := fingerprintOf(newKey)
		if strings.Contains(joined, oldPrint) && strings.Contains(joined, newPrint) && strings.Contains(joined, "type trust bob") {
			if len(s.toasts) != 0 {
				t.Fatalf("warning used a toast: %+v", s.toasts)
			}
			return
		}
	}
	t.Fatalf("desk log %v toasts %+v", s.lines, s.toasts)
}

func TestKeyChangedInviteResurfacesAfterTrust(t *testing.T) {
	oldKey := testPublic(t)
	newKey := testPublic(t)
	const reqID = "req-key-change"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replyMockAuth(w, r) {
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/pending" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"request_id":"` + reqID + `","from_key":"` + oldKey + `","from_identity":"` + newKey + `"}]`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := testPinApp(t)
	a.base = srv.URL
	a.token = "dev"
	a.identity = priv
	a.pendingPoll = 5 * time.Millisecond
	a.ctx = ctx
	a.deskCh = make(chan tea.Msg, 32)
	if err := a.checkPeerPin(oldKey, oldKey); err != nil {
		t.Fatal(err)
	}

	go a.pollPending()
	notes := waitDeskNotes(t, a.deskCh, time.Second, func(got []note) bool {
		return deskHasText(got, "request id: "+reqID)
	})
	if !deskHasText(notes, "WARNING: peer identity key changed for "+oldKey) {
		t.Fatalf("warning %+v", notes)
	}
	if deskHasInvite(notes, reqID) {
		t.Fatalf("invite shown before trust: %+v", notes)
	}

	if err := a.acceptPin(oldKey); err != nil {
		t.Fatal(err)
	}
	notes = append(notes, waitDeskNotes(t, a.deskCh, time.Second, func(got []note) bool {
		return deskHasInvite(got, reqID)
	})...)
	if !deskHasInvite(notes, reqID) {
		t.Fatalf("invite did not resurface: %+v", notes)
	}
}

func waitDeskNotes(t *testing.T, ch <-chan tea.Msg, wait time.Duration, ready func([]note) bool) []note {
	t.Helper()
	var got []note
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		select {
		case msg := <-ch:
			if n, ok := msg.(note); ok {
				got = append(got, n)
			}
		case <-time.After(5 * time.Millisecond):
		}
		if ready(got) {
			return got
		}
	}
	t.Fatalf("desk notes %+v", got)
	return got
}

func deskHasText(notes []note, want string) bool {
	for _, n := range notes {
		if n.kind == noteText && strings.Contains(n.text, want) {
			return true
		}
	}
	return false
}

func deskHasInvite(notes []note, id string) bool {
	for _, n := range notes {
		if n.kind == noteInvite && n.id == id {
			return true
		}
	}
	return false
}
