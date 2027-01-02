package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Aryagorjipour/surface/pkg/session"
)

type v051PinDocument struct {
	Version   int                    `json:"version"`
	Keys      []string               `json:"keys"`
	Labels    map[string]string      `json:"labels"`
	Redirects map[string]string      `json:"redirects,omitempty"`
	Verified  map[string]verifiedPin `json:"verified,omitempty"`
}

type v051PrekeyFile struct {
	Snapshot session.PreKeySnapshot          `json:"snapshot"`
	Sessions map[string]session.RatchetState `json:"sessions,omitempty"`
}

func testdataV051(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join("testdata", "v0.5.1", name)
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(testdataV051(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestLoadV051PinsWithoutMigration(t *testing.T) {
	raw := readTestdata(t, "pins.json")
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatal(err)
	}
	if _, ok := probe["pending"]; ok {
		t.Fatal("v0.5.1 fixture unexpectedly has pending")
	}
	peerKey := strings.TrimSpace(string(readTestdata(t, "peer.key")))
	a := testPinApp(t)
	path, err := pinsPath(a.pinsRoot, a.myKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.loadPins(); err != nil {
		t.Fatal(err)
	}
	if got := a.resolvePeer("bob"); got != peerKey {
		t.Fatalf("label %s", got)
	}
	if len(a.pendingPins) != 0 {
		t.Fatalf("pending %+v", a.pendingPins)
	}
}

func TestNewPinsReadableByV051Shape(t *testing.T) {
	a := testPinApp(t)
	oldKey := testPublic(t)
	newKey := testPublic(t)
	if err := a.bindLabel("bob", oldKey); err != nil {
		t.Fatal(err)
	}
	if err := a.checkPeerPin("bob", newKey); err != errKeyChanged {
		t.Fatalf("check: %v", err)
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
	if doc.Version != pinsVersion {
		t.Fatalf("version %d", doc.Version)
	}
	if doc.Pending["bob"].OldKey != oldKey || doc.Pending["bob"].NewKey != newKey {
		t.Fatalf("pending %+v", doc.Pending)
	}
	var old v051PinDocument
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	if old.Version != 1 || old.Labels["bob"] != oldKey {
		t.Fatalf("v0.5.1 shape %+v", old)
	}
}

func TestPendingPinSurvivesRestart(t *testing.T) {
	a := testPinApp(t)
	oldKey := testPublic(t)
	newKey := testPublic(t)
	if err := a.bindLabel("bob", oldKey); err != nil {
		t.Fatal(err)
	}
	if err := a.checkPeerPin("bob", newKey); err != errKeyChanged {
		t.Fatalf("check: %v", err)
	}
	reloaded := &app{myKey: "alice", pinsRoot: a.pinsRoot}
	if err := reloaded.loadPins(); err != nil {
		t.Fatal(err)
	}
	pending, ok := reloaded.pendingPins["bob"]
	if !ok || pending.oldKey != oldKey || pending.newKey != newKey || pending.ref != "bob" {
		t.Fatalf("reloaded pending %+v", reloaded.pendingPins)
	}
	if got := reloaded.resolvePeer("bob"); got != oldKey {
		t.Fatalf("pin overwritten %s", got)
	}
	if err := reloaded.checkPeerPin("bob", newKey); err != errKeyChanged {
		t.Fatalf("restart check: %v", err)
	}
	if err := reloaded.acceptPin("bob"); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.resolvePeer("bob"); got != newKey {
		t.Fatalf("trusted %s", got)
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
	if len(doc.Pending) != 0 {
		t.Fatalf("pending remained %+v", doc.Pending)
	}
}

func TestPendingMatchUsesOldKeyOrRef(t *testing.T) {
	oldKey := testPublic(t)
	other := testPublic(t)
	labeled := pendingPin{ref: "Omar", oldKey: oldKey, newKey: other}
	if !pendingAppliesTo(labeled, oldKey) {
		t.Fatal("oldKey match")
	}
	if pendingAppliesTo(labeled, other) {
		t.Fatal("new key matched")
	}
	keyed := pendingPin{ref: oldKey, oldKey: oldKey, newKey: other}
	if !pendingAppliesTo(keyed, oldKey) {
		t.Fatal("ref match")
	}
	if pendingAppliesTo(keyed, testPublic(t)) {
		t.Fatal("unrelated peer matched")
	}
}

func TestStageKeyChangeReportsSaveFailure(t *testing.T) {
	a := testPinApp(t)
	oldKey := testPublic(t)
	newKey := testPublic(t)
	if err := a.bindLabel("bob", oldKey); err != nil {
		t.Fatal(err)
	}
	prev := renamePins
	renamePins = func(string, string) error { return errors.New("disk full") }
	t.Cleanup(func() { renamePins = prev })
	out := captureStdout(t, func() {
		if err := a.checkPeerPin("bob", newKey); err != errKeyChanged {
			t.Fatalf("check: %v", err)
		}
	})
	if !strings.Contains(out, "peer pins were not saved") {
		t.Fatalf("missing persist warning in %q", out)
	}
	pending, ok := a.pendingPins["bob"]
	if !ok || pending.newKey != newKey {
		t.Fatalf("pending dropped %+v", a.pendingPins)
	}
	if got := a.resolvePeer("bob"); got != oldKey {
		t.Fatalf("pin overwritten %s", got)
	}
}

func TestLoadV051StoreWithoutMigration(t *testing.T) {
	raw := readTestdata(t, "store.json")
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatal(err)
	}
	if _, ok := probe["session_modes"]; ok {
		t.Fatal("v0.5.1 fixture unexpectedly has session_modes")
	}
	sessionPeer := strings.TrimSpace(string(readTestdata(t, "session.peer")))
	id, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	a := &app{
		myKey:      "bob",
		identity:   id.PrivateKey(),
		sessionID:  id,
		pinsRoot:   t.TempDir(),
		prekeyRoot: t.TempDir(),
		offline:    map[string]*offlineSession{},
		out:        &lockedBuffer{},
	}
	path, err := prekeysPath(a.prekeyRoot, a.myKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.ensurePreKeys(); err != nil {
		t.Fatal(err)
	}
	a.offlineMu.Lock()
	sess := a.offline[sessionPeer]
	a.offlineMu.Unlock()
	if sess == nil || sess.ratchet == nil {
		t.Fatal("v0.5.1 session missing")
	}
	if sess.mode != "" {
		t.Fatalf("mode %q", sess.mode)
	}
}

func TestNewStoreReadableByV051Shape(t *testing.T) {
	bob := testOfflineApp(t, "bob")
	alice, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := bob.prekeys.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	initial, _, neg, err := session.InitiatePQXDH(alice, bundle, session.X3DHOptions{FirstPlaintext: []byte("hello")})
	if err != nil {
		t.Fatal(err)
	}
	rawInitial, err := session.EncodeInitial(initial)
	if err != nil {
		t.Fatal(err)
	}
	bob.openOfflineInitial("alice", rawInitial)
	if err := bob.savePreKeyStore(bob.prekeys); err != nil {
		t.Fatal(err)
	}
	path, err := prekeysPath(bob.prekeyRoot, bob.myKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file prekeyFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	aliceKey := sessionPublicText(alice.PublicKey())
	if file.SessionModes[aliceKey] != sessionModePQXDH {
		t.Fatalf("modes %+v neg %+v", file.SessionModes, neg)
	}
	var old v051PrekeyFile
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	if _, ok := old.Sessions[aliceKey]; !ok {
		t.Fatalf("v0.5.1 sessions %+v", old.Sessions)
	}
}

func TestSessionModeSurvivesRestart(t *testing.T) {
	bob := testOfflineApp(t, "bob")
	alice, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := bob.prekeys.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	initial, aliceR, _, err := session.InitiatePQXDH(alice, bundle, session.X3DHOptions{FirstPlaintext: []byte("hello")})
	if err != nil {
		t.Fatal(err)
	}
	rawInitial, err := session.EncodeInitial(initial)
	if err != nil {
		t.Fatal(err)
	}
	bob.openOfflineInitial("alice", rawInitial)
	if err := bob.savePreKeyStore(bob.prekeys); err != nil {
		t.Fatal(err)
	}
	aliceKey := sessionPublicText(alice.PublicKey())
	restarted := testOfflineAppFromDisk(t, bob)
	restarted.offlineMu.Lock()
	sess := restarted.offline[aliceKey]
	restarted.offlineMu.Unlock()
	if sess == nil || sess.mode != sessionModePQXDH {
		t.Fatalf("restarted session %+v", sess)
	}
	follow, err := aliceR.Encrypt([]byte("follow-up"))
	if err != nil {
		t.Fatal(err)
	}
	if !restarted.openOfflineRatchet(aliceKey, mustEncodeRatchet(t, follow)) {
		t.Fatal("follow-up failed")
	}
}

func TestClassicSessionModeSurvivesRestart(t *testing.T) {
	bob := testOfflineApp(t, "bob")
	alice, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bob.offlineMu.Lock()
	_, ratchet, err := session.InitiateX3DH(alice, mustClassicBundle(t, bob), session.X3DHOptions{FirstPlaintext: []byte("classic")})
	if err != nil {
		bob.offlineMu.Unlock()
		t.Fatal(err)
	}
	peer := sessionPublicText(alice.PublicKey())
	bob.offline[peer] = &offlineSession{peer: peer, ratchet: ratchet, mode: sessionModeClassicX3DH}
	bob.offlineMu.Unlock()
	if err := bob.savePreKeyStore(bob.prekeys); err != nil {
		t.Fatal(err)
	}
	restarted := testOfflineAppFromDisk(t, bob)
	restarted.offlineMu.Lock()
	sess := restarted.offline[peer]
	restarted.offlineMu.Unlock()
	if sess == nil || sess.mode != sessionModeClassicX3DH {
		t.Fatalf("classic mode %+v", sess)
	}
}

func mustEncodeRatchet(t *testing.T, msg session.RatchetMessage) []byte {
	t.Helper()
	raw, err := session.EncodeRatchet(msg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustClassicBundle(t *testing.T, a *app) session.PreKeyBundle {
	t.Helper()
	bundle, err := a.prekeys.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bundle.PQPreKeyID = 0
	bundle.PQPreKey = nil
	bundle.PQPreKeySig = nil
	return bundle
}
