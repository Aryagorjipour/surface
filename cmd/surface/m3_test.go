package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/mailboxclient"
	"github.com/Aryagorjipour/surface/pkg/mls"
	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func TestCryptoModeFromSnapshot(t *testing.T) {
	live := testPublic(t)
	pq := testPublic(t)
	classic := testPublic(t)
	unknown := testPublic(t)
	none := testPublic(t)
	snap := deskSnapshot{
		liveIDs:      map[string]ConvID{live: "req-live"},
		offlinePeers: map[string]bool{pq: true, classic: true, unknown: true},
		sessionModes: map[string]string{pq: sessionModePQXDH, classic: sessionModeClassicX3DH},
	}
	if cryptoForPeer(snap, live) != cryptoLive {
		t.Fatal("live")
	}
	if cryptoForPeer(snap, pq) != cryptoPQXDH {
		t.Fatal("pqxdh")
	}
	if cryptoForPeer(snap, classic) != cryptoClassic {
		t.Fatal("classic")
	}
	if cryptoForPeer(snap, unknown) != cryptoUnknown {
		t.Fatal("unknown")
	}
	if cryptoForPeer(snap, none) != cryptoNone {
		t.Fatal("none")
	}
	if got := cryptoHeader(cryptoPQXDH, false, false, false); got != "PQXDH · hybrid start · classical ratchet" {
		t.Fatalf("pq header %q", got)
	}
	if got := cryptoHeader(cryptoLive, false, false, false); got != "wire-v2 · classical X25519 · live" {
		t.Fatalf("live header %q", got)
	}
	if got := cryptoHeader(cryptoLiveHybrid, false, false, false); got != "wire-v3 · hybrid X25519+ML-KEM-1024 · live" {
		t.Fatalf("hybrid header %q", got)
	}
	hybrid := testPublic(t)
	snap.liveIDs[hybrid] = "req-hybrid"
	snap.liveWires = map[string]byte{hybrid: session.WireVersionV3}
	if cryptoForPeer(snap, hybrid) != cryptoLiveHybrid {
		t.Fatal("hybrid live")
	}
	if got := cryptoHeader(cryptoMLS, false, false, false); got != "MLS-classical" {
		t.Fatalf("mls header %q", got)
	}
	if got := cryptoHeader(cryptoUnknown, false, false, false); got != "async · crypto unknown" {
		t.Fatalf("unknown header %q", got)
	}
}

func TestVerificationBadgePrecedence(t *testing.T) {
	key := testPublic(t)
	snap := deskSnapshot{verified: map[string]bool{key: true}}
	if verifyForPeer(snap, key) != verifyOK {
		t.Fatal("verified")
	}
	snap.verified[key] = false
	if verifyForPeer(snap, key) != verifyUnverified {
		t.Fatal("unverified")
	}
	snap.pending = []pendingPin{{ref: "bob", oldKey: key, newKey: testPublic(t)}}
	if verifyForPeer(snap, key) != verifyChanged {
		t.Fatal("changed")
	}
	if _, ok := pendingForKey(snap.pending, key); !ok {
		t.Fatal("oldKey match")
	}
	if _, ok := pendingForKey([]pendingPin{{ref: key, oldKey: testPublic(t)}}, key); !ok {
		t.Fatal("ref match")
	}
}

func TestEscKeepsDraftAndCtrlUClears(t *testing.T) {
	s := newScreen(nil)
	s.phase = phaseChat
	s.focus = focusCompose
	s.compose = "keep me"
	s.cursor = len([]rune(s.compose))
	next, _, _ := reduce(s, key("esc"))
	if next.focus != focusPeers {
		t.Fatalf("focus %d", next.focus)
	}
	if next.compose != "keep me" {
		t.Fatalf("draft %q", next.compose)
	}
	next.focus = focusCompose
	next, _, _ = reduce(next, tea.KeyMsg{Type: tea.KeyCtrlU})
	if next.compose != "" || next.cursor != 0 {
		t.Fatalf("cleared %q %d", next.compose, next.cursor)
	}
}

func TestKeyChangeBlocksComposeAndKeepsDraft(t *testing.T) {
	peer := testPublic(t)
	s := newScreen(nil)
	s.phase = phaseChat
	s.focus = focusCompose
	s.compose = "do not send"
	s.cursor = len([]rune(s.compose))
	s, _, _ = reduce(s, snapshotMsg(deskSnapshot{
		focused:     true,
		focusedPeer: peer,
		liveIDs:     map[string]ConvID{peer: "req-1"},
		pending:     []pendingPin{{ref: "omar", oldKey: peer, newKey: testPublic(t)}},
	}))
	next, in, cmd := reduce(s, key("enter"))
	if in.line != "" {
		t.Fatalf("dispatched %q", in.line)
	}
	if next.compose != "do not send" {
		t.Fatalf("draft lost %q", next.compose)
	}
	if cmd == nil || len(next.toasts) != 1 || !strings.Contains(next.toasts[0].text, "key changed") {
		t.Fatalf("toast %+v cmd %v", next.toasts, cmd)
	}
	next.compose = "trust omar"
	next.cursor = len([]rune(next.compose))
	_, in, _ = reduce(next, key("enter"))
	if in.line != "trust omar" {
		t.Fatalf("command blocked %q", in.line)
	}
}

func TestTrustThenVerifyBadges(t *testing.T) {
	id, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	oldID, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	newID, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	oldKey := sessionPublicText(oldID.PublicKey())
	newKey := sessionPublicText(newID.PublicKey())
	a := testPinApp(t)
	a.identity = id.PrivateKey()
	a.sessionID = id
	if err := a.bindLabel("omar", oldKey); err != nil {
		t.Fatal(err)
	}
	fp, err := session.SafetyNumber(id.PublicKey(), oldID.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.verifiedPins[oldKey] = verifiedPin{SafetyNumber: fp.Display, VerifiedAt: "2026-01-01T00:00:00Z"}
	a.mu.Unlock()
	if err := a.checkPeerPin("omar", newKey); err != errKeyChanged {
		t.Fatalf("change %v", err)
	}
	snap := a.captureDeskSnapshot()
	if verifyForPeer(snap, oldKey) != verifyChanged {
		t.Fatalf("pending badge %v", verifyForPeer(snap, oldKey))
	}
	if err := a.acceptPin("omar"); err != nil {
		t.Fatal(err)
	}
	snap = a.captureDeskSnapshot()
	if verifyForPeer(snap, newKey) != verifyUnverified {
		t.Fatalf("after trust %v", verifyForPeer(snap, newKey))
	}
	if err := a.markSafetyVerified(newKey); err != nil {
		t.Fatal(err)
	}
	snap = a.captureDeskSnapshot()
	if verifyForPeer(snap, newKey) != verifyOK {
		t.Fatalf("after verify %v", verifyForPeer(snap, newKey))
	}
}

func TestBlockedLiveSendWritesNoBytes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peer := testPublic(t)
	a := testPinApp(t)
	a.ctx = ctx
	a.cancel = cancel
	a.maxChats = 4
	a.initRegistry()
	other := attachPipeOther(t, a.registry, "req-peer", peer)
	if err := a.bindLabel("omar", peer); err != nil {
		t.Fatal(err)
	}
	if err := a.checkPeerPin("omar", testPublic(t)); err != errKeyChanged {
		t.Fatal("stage")
	}
	if err := a.handleLine("secret-bytes"); err != errKeyChanged {
		t.Fatalf("send %v", err)
	}
	readCtx, stop := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer stop()
	if frame, err := other.Read(readCtx); err == nil {
		t.Fatalf("bytes left %q", frame)
	}
}

func TestRestartKeepsSendBlocked(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peer := testPublic(t)
	a := testPinApp(t)
	if err := a.bindLabel("omar", peer); err != nil {
		t.Fatal(err)
	}
	if err := a.checkPeerPin("omar", testPublic(t)); err != errKeyChanged {
		t.Fatal("stage")
	}
	reloaded := &app{myKey: a.myKey, pinsRoot: a.pinsRoot, ctx: ctx, cancel: cancel, maxChats: 4, out: a.out}
	if err := reloaded.loadPins(); err != nil {
		t.Fatal(err)
	}
	reloaded.initRegistry()
	other := attachPipeOther(t, reloaded.registry, "req-peer", peer)
	if err := reloaded.handleLine("after-restart"); err != errKeyChanged {
		t.Fatalf("send %v", err)
	}
	readCtx, stop := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer stop()
	if frame, err := other.Read(readCtx); err == nil {
		t.Fatalf("bytes left after restart %q", frame)
	}
	s := newScreen(reloaded)
	s.phase = phaseChat
	s.focus = focusCompose
	s.width, s.height = 80, 24
	s.ascii = false
	s.noColor = true
	view := ansi.Strip(s.View())
	if !strings.Contains(view, "key changed") || !strings.Contains(view, "KEY CHANGED") {
		t.Fatalf("restart view %q", view)
	}
}

func TestBlockedChannelSendWritesNoBytes(t *testing.T) {
	self, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	peerKey := sessionPublicText(peer.PublicKey())
	a := testPinApp(t)
	a.channelsRoot = a.pinsRoot
	a.sessionID = self
	a.identity = self.PrivateKey()
	ch, _, err := mls.CreateChannel(self, mls.ModeGroup, []byte("crew"))
	if err != nil {
		t.Fatal(err)
	}
	kp, err := mls.NewKeyPackage(peer)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.Invite(kp.Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Commit(); err != nil {
		t.Fatal(err)
	}
	stored, err := storeChannel(ch, storedChannel{Label: "Crew", Mode: string(mls.ModeGroup)})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.saveChannelFile(channelFile{Version: channelVersion, Channels: map[string]storedChannel{"crew": stored}}); err != nil {
		t.Fatal(err)
	}
	if err := a.bindLabel("mina", peerKey); err != nil {
		t.Fatal(err)
	}
	if err := a.checkPeerPin("mina", testPublic(t)); err != errKeyChanged {
		t.Fatal("stage")
	}
	if err := a.sendChannel("crew", "nope"); err != errKeyChanged {
		t.Fatalf("channel send %v", err)
	}
}

func TestRenderBadgesAtTwoSizesAndModes(t *testing.T) {
	peer := testPublic(t)
	sizes := [][2]int{{80, 24}, {46, 13}}
	for _, size := range sizes {
		for _, ascii := range []bool{false, true} {
			s := newScreen(nil)
			s.phase = phaseChat
			s.width, s.height = size[0], size[1]
			s.ascii = ascii
			s.noColor = true
			s, _, _ = applyNote(s, note{kind: noteLookup, key: peer, state: "available"})
			s, _, _ = reduce(s, snapshotMsg(deskSnapshot{
				labels:       map[string]string{"Mina": peer},
				focused:      true,
				focusedPeer:  peer,
				focusedLines: []string{"peer: hello"},
				liveIDs:      map[string]ConvID{peer: "req-mina"},
			}))
			view := s.View()
			plain := ansi.Strip(view)
			if strings.Contains(view, "\x1b[") {
				t.Fatalf("%dx%d ascii=%v color %q", size[0], size[1], ascii, view)
			}
			if !strings.Contains(plain, "wire-v2") {
				t.Fatalf("%dx%d ascii=%v missing crypto %q", size[0], size[1], ascii, plain)
			}
			if ascii {
				if !strings.Contains(plain, "[?]") || strings.Contains(plain, "✓") || strings.Contains(plain, " · ") {
					t.Fatalf("ascii frame %q", plain)
				}
			} else if !strings.Contains(plain, "? unverified") && !strings.Contains(plain, "?") {
				t.Fatalf("unicode frame %q", plain)
			}
			lines := strings.Split(plain, "\n")
			if len(lines) != size[1] {
				t.Fatalf("%dx%d lines %d", size[0], size[1], len(lines))
			}
		}
	}
}

func TestRenderPQXDHAndMLSHeaders(t *testing.T) {
	peer := testPublic(t)
	s := newScreen(nil)
	s.phase = phaseChat
	s.width, s.height = 80, 24
	s.ascii = false
	s.noColor = true
	s, _, _ = reduce(s, snapshotMsg(deskSnapshot{
		focused:      true,
		focusedPeer:  peer,
		focusedLines: []string{"peer: async"},
		offlinePeers: map[string]bool{peer: true},
		sessionModes: map[string]string{peer: sessionModePQXDH},
	}))
	plain := ansi.Strip(s.View())
	if !strings.Contains(plain, "PQXDH · hybrid start · classical ratchet") {
		t.Fatalf("pqxdh %q", plain)
	}
	s.openChannel = "news"
	s, _, _ = reduce(s, snapshotMsg(deskSnapshot{
		ownKey: testPublic(t),
		channels: []channelSnap{{
			id: "news", label: "news", membersOK: true,
			members: []string{peer},
		}},
	}))
	plain = ansi.Strip(s.View())
	if !strings.Contains(plain, "MLS-classical") || !strings.Contains(plain, "ML") {
		t.Fatalf("mls %q", plain)
	}
}

func TestRenderKeyChangeWarning(t *testing.T) {
	peer := testPublic(t)
	presented := testPublic(t)
	s := newScreen(nil)
	s.phase = phaseChat
	s.width, s.height = 80, 24
	s.ascii = false
	s.noColor = true
	s, _, _ = reduce(s, snapshotMsg(deskSnapshot{
		labels:       map[string]string{"Omar": peer},
		focused:      true,
		focusedPeer:  peer,
		focusedLines: []string{"peer: hi"},
		liveIDs:      map[string]ConvID{peer: "req-omar"},
		offlinePeers: map[string]bool{peer: true},
		sessionModes: map[string]string{peer: sessionModePQXDH},
		pending:      []pendingPin{{ref: "Omar", oldKey: peer, newKey: presented}},
	}))
	plain := ansi.Strip(s.View())
	for _, want := range []string{"! key changed", "wire-v2 · classical X25519 · live", "! KEY CHANGED — new key refused", "trust Omar accepts the new key as unverified"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("missing %q in %q", want, plain)
		}
	}
	s.width, s.height = 46, 13
	plain = ansi.Strip(s.View())
	if !strings.Contains(plain, "! KEY CHANGED — refused") || !strings.Contains(plain, "F2 details") {
		t.Fatalf("narrow %q", plain)
	}
}

func TestSanitizePeerLabelRendering(t *testing.T) {
	peer := testPublic(t)
	s := newScreen(nil)
	s.width, s.height = 80, 24
	s.ascii = false
	s.noColor = true
	s, _, _ = applyNote(s, note{kind: noteLookup, key: peer, state: "available"})
	s, _, _ = reduce(s, snapshotMsg(deskSnapshot{
		labels: map[string]string{"Mi\x1b[31mna\u202e": peer},
	}))
	plain := ansi.Strip(s.View())
	if strings.Contains(plain, "\x1b") || strings.Contains(plain, "\u202e") {
		t.Fatalf("unsanitized %q", plain)
	}
	if !strings.Contains(plain, "Mina") && !strings.Contains(plain, "Mi") {
		t.Fatalf("label %q", plain)
	}
}

func attachPipeOther(t *testing.T, r *Registry, id ConvID, peer string) transport.Transport {
	t.Helper()
	dialer, _ := admittedPair(t)
	conn, other := transport.Pipe()
	t.Cleanup(func() {
		_ = conn.Close()
		_ = other.Close()
	})
	if _, err := r.Attach(AttachReq{ID: id, Peer: peer, Sess: dialer, Conn: conn}); err != nil {
		t.Fatal(err)
	}
	return other
}

func TestMismatchedSafetyNumberIsUnverified(t *testing.T) {
	id, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	peerID, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	peer := sessionPublicText(peerID.PublicKey())
	a := testPinApp(t)
	a.identity = id.PrivateKey()
	a.sessionID = id
	if err := a.bindLabel("mina", peer); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.verifiedPins[peer] = verifiedPin{SafetyNumber: "00000 00000", VerifiedAt: "2026-01-01T00:00:00Z"}
	a.mu.Unlock()
	snap := a.captureDeskSnapshot()
	if snap.verified[peer] {
		t.Fatal("mismatched safety number rendered verified")
	}
}

type recordingMailbox struct {
	puts int
}

func (r *recordingMailbox) Put(context.Context, mailboxclient.DropID, []byte) error {
	r.puts++
	return nil
}

func (r *recordingMailbox) Pull(context.Context, mailboxclient.Slot) ([]mailboxclient.Stored, error) {
	return nil, nil
}

func (r *recordingMailbox) Delete(context.Context, mailboxclient.DropID) error {
	return nil
}

func TestBlockedLeaveWritesNoBytes(t *testing.T) {
	peer := testPublic(t)
	a := testPinApp(t)
	a.ctx = context.Background()
	remote := &recordingMailbox{}
	dir := t.TempDir()
	box, err := mailboxclient.Open(mailboxclient.Config{
		Dir: dir, Me: "alice", TTL: time.Hour, Remote: remote,
		Busy: func(string) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	held, err := mailboxclient.Open(mailboxclient.Config{
		Dir: t.TempDir(), Me: "bob", TTL: time.Hour, Remote: remote,
		Busy: func(string) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := box.Hold("bob", held.Public().String()); err != nil {
		t.Fatal(err)
	}
	a.setMailboxBox(box)
	if err := a.bindLabel("bob", peer); err != nil {
		t.Fatal(err)
	}
	if err := a.checkPeerPin("bob", testPublic(t)); err != errKeyChanged {
		t.Fatal("stage")
	}
	if err := a.handleLine("leave bob secret-leave"); err != errKeyChanged {
		t.Fatalf("leave %v", err)
	}
	if remote.puts != 0 {
		t.Fatalf("mailbox puts %d", remote.puts)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "outbox"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("outbox %d", len(entries))
	}
}

func TestResumeDropsQueuedSendAfterKeyChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peer := testPublic(t)
	a := testPinApp(t)
	a.ctx = ctx
	a.cancel = cancel
	a.maxChats = 4
	a.initRegistry()
	dialer, _ := admittedPair(t)
	conn, other := transport.Pipe()
	t.Cleanup(func() {
		_ = conn.Close()
		_ = other.Close()
	})
	if _, err := a.registry.Attach(AttachReq{ID: "req-peer", Peer: peer, Sess: dialer, Conn: conn}); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	waitConvEvent(t, a.registry.Events(), EvBroke, "req-peer")
	if err := a.bindLabel("omar", peer); err != nil {
		t.Fatal(err)
	}
	if err := a.handleLine("queued-before-change"); err != nil {
		t.Fatal(err)
	}
	if err := a.checkPeerPin("omar", testPublic(t)); err != errKeyChanged {
		t.Fatal("stage")
	}
	resumeLeft, resumeRight := transport.Pipe()
	t.Cleanup(func() {
		_ = resumeLeft.Close()
		_ = resumeRight.Close()
	})
	a.dropQueuedSendsIfBlocked("req-peer")
	if err := a.registry.DeliverResume("req-peer", resumeLeft, dialer); err != nil {
		t.Fatal(err)
	}
	waitConvEvent(t, a.registry.Events(), EvResumed, "req-peer")
	readCtx, stop := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer stop()
	if frame, err := resumeRight.Read(readCtx); err == nil {
		t.Fatalf("queued bytes left after resume %q", frame)
	}
}

func TestSurfaceDoesNotFanOutPairwiseGroups(t *testing.T) {
	if _, _, lobby := parseLobbyVerb("group send crew hello"); lobby {
		t.Fatal("group is a lobby verb")
	}
	a := testPinApp(t)
	a.ctx = context.Background()
	a.initRegistry()
	if err := a.handleLine("group send crew hello"); err != nil {
		t.Fatal(err)
	}
}
