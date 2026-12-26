package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/Aryagorjipour/surface/pkg/mailboxclient"
	"github.com/Aryagorjipour/surface/pkg/session"
)

func TestForgedKeyChangeLeavesVerifiedPinUntouched(t *testing.T) {
	bob := testOfflineApp(t, "bob")
	alice, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	aliceKey := sessionPublicText(alice.PublicKey())
	if err := bob.bindLabel("alice", aliceKey); err != nil {
		t.Fatal(err)
	}
	bob.identity = bob.sessionID.PrivateKey()
	if err := bob.markSafetyVerified("alice"); err != nil {
		t.Fatal(err)
	}
	path, err := pinsPath(bob.pinsRoot, bob.myKey)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var beforeDoc pinDocument
	if err := json.Unmarshal(before, &beforeDoc); err != nil {
		t.Fatal(err)
	}
	if beforeDoc.Verified[aliceKey].SafetyNumber == "" {
		t.Fatal("verified flag missing before forged message")
	}

	forger, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := bob.prekeys.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	initial, _, _, err := session.InitiatePQXDH(forger, bundle, session.X3DHOptions{FirstPlaintext: []byte("forged")})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := session.EncodeInitial(initial)
	if err != nil {
		t.Fatal(err)
	}
	bob.openOfflineInitial("alice", raw)

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("forged key change mutated pins.json\nbefore %s\nafter %s", before, after)
	}
	if got := bob.resolvePeer("alice"); got != aliceKey {
		t.Fatalf("pin changed to %s", got)
	}
	if !bob.safetyVerified(aliceKey, beforeDoc.Verified[aliceKey].SafetyNumber) {
		t.Fatal("verified flag cleared by forged message")
	}
}

func TestTamperedInitialDoesNotPin(t *testing.T) {
	bob := testOfflineApp(t, "bob")
	alice, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := bob.prekeys.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	initial, _, _, err := session.InitiatePQXDH(alice, bundle, session.X3DHOptions{FirstPlaintext: []byte("nope")})
	if err != nil {
		t.Fatal(err)
	}
	initial.Payload.Ciphertext[len(initial.Payload.Ciphertext)-1] ^= 0xff
	raw, err := session.EncodeInitial(initial)
	if err != nil {
		t.Fatal(err)
	}
	bob.openOfflineInitial("alice", raw)
	if err := bob.ensurePins(); err != nil {
		t.Fatal(err)
	}
	if got := bob.resolvePeer("alice"); got != "alice" {
		t.Fatalf("tampered initial pinned %s", got)
	}
	path, err := pinsPath(bob.pinsRoot, bob.myKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("tampered initial wrote pins.json")
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestOfflineRestartDecryptsFollowUp(t *testing.T) {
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
	follow, err := aliceR.Encrypt([]byte("follow-up"))
	if err != nil {
		t.Fatal(err)
	}
	rawInitial, err := session.EncodeInitial(initial)
	if err != nil {
		t.Fatal(err)
	}
	rawFollow, err := session.EncodeRatchet(follow)
	if err != nil {
		t.Fatal(err)
	}
	bob.openOfflineEnvelopes([]mailboxclient.Delivered{{
		From: mustPeerName(t, "alice"),
		Text: mustSessionLine(t, rawInitial),
	}})
	if bob.resolvePeer("alice") == "alice" {
		t.Fatal("successful initial did not pin alice")
	}

	restarted := testOfflineAppFromDisk(t, bob)
	restarted.openOfflineEnvelopes([]mailboxclient.Delivered{{
		From: mustPeerName(t, "alice"),
		Text: mustSessionLine(t, rawFollow),
	}})
	out := restarted.out.(*lockedBuffer).String()
	if !strings.Contains(out, "follow-up") {
		t.Fatalf("restart follow-up %q", out)
	}
}

func TestCollectBatchOpensInitialBeforeFollowUp(t *testing.T) {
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
	follow, err := aliceR.Encrypt([]byte("follow-up"))
	if err != nil {
		t.Fatal(err)
	}
	rawInitial, err := session.EncodeInitial(initial)
	if err != nil {
		t.Fatal(err)
	}
	rawFollow, err := session.EncodeRatchet(follow)
	if err != nil {
		t.Fatal(err)
	}
	bob.openOfflineEnvelopes([]mailboxclient.Delivered{
		{From: mustPeerName(t, "alice"), Text: mustSessionLine(t, rawFollow)},
		{From: mustPeerName(t, "alice"), Text: mustSessionLine(t, rawInitial)},
	})
	out := bob.out.(*lockedBuffer).String()
	if !strings.Contains(out, "hello") || !strings.Contains(out, "follow-up") {
		t.Fatalf("batch output %q", out)
	}
}

func TestPublishRefillsAfterConnectorDrain(t *testing.T) {
	base, _ := startPathConnector(t)
	bob := testOfflineApp(t, "bob")
	bob.base = base
	bob.token = "dev"
	bob.ctx = context.Background()
	if err := bob.publishLocalPreKeys(); err != nil {
		t.Fatal(err)
	}
	alice, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	aliceClient, err := connectorclient.New(connectorclient.Config{
		BaseURL:   base,
		Identity:  alice.PrivateKey(),
		JoinToken: "dev",
	})
	if err != nil {
		t.Fatal(err)
	}
	for {
		got, err := aliceClient.FetchPreKeyBundle(bob.ctx, bob.peerKey())
		if err != nil {
			t.Fatal(err)
		}
		if !got.HasOneTimePreKey() {
			break
		}
	}
	if err := bob.publishLocalPreKeys(); err != nil {
		t.Fatal(err)
	}
	got, err := aliceClient.FetchPreKeyBundle(bob.ctx, bob.peerKey())
	if err != nil {
		t.Fatal(err)
	}
	if !got.HasOneTimePreKey() {
		t.Fatal("connector pool stayed empty after refill")
	}
}

func testOfflineApp(t *testing.T, name string) *app {
	t.Helper()
	id, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	store, err := session.NewPreKeyStore(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RotatePQPreKey(); err != nil {
		t.Fatal(err)
	}
	if err := store.GenerateOneTimePreKeys(2); err != nil {
		t.Fatal(err)
	}
	a := &app{
		myKey:      name,
		identity:   id.PrivateKey(),
		sessionID:  id,
		prekeys:    store,
		pinsRoot:   t.TempDir(),
		prekeyRoot: t.TempDir(),
		offline:    map[string]*offlineSession{},
		out:        &lockedBuffer{},
	}
	if err := a.savePreKeyStore(store); err != nil {
		t.Fatal(err)
	}
	return a
}

func testOfflineAppFromDisk(t *testing.T, src *app) *app {
	t.Helper()
	a := &app{
		myKey:      src.myKey,
		identity:   src.identity,
		sessionID:  src.sessionID,
		pinsRoot:   src.pinsRoot,
		prekeyRoot: src.prekeyRoot,
		offline:    map[string]*offlineSession{},
		out:        &lockedBuffer{},
	}
	if err := a.ensurePreKeys(); err != nil {
		t.Fatal(err)
	}
	if err := a.loadPins(); err != nil {
		t.Fatal(err)
	}
	return a
}

func mustPeerName(t *testing.T, name string) mailboxclient.PeerName {
	t.Helper()
	n, err := mailboxclient.ParsePeer(name)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func mustSessionLine(t *testing.T, raw []byte) string {
	t.Helper()
	line, err := mailboxclient.EncodeSessionLine(raw)
	if err != nil {
		t.Fatal(err)
	}
	return line
}
