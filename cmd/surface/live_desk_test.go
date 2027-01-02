package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/conv"
	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func liveDeskScreen(peer string, wire byte, resume bool, notes []string) screen {
	s := newScreen(nil)
	s.phase = phaseChat
	s.width, s.height = 80, 24
	s.ascii = false
	s.noColor = true
	s, _, _ = applyNote(s, note{kind: noteLookup, key: peer, state: "available"})
	wires := map[string]byte{}
	if wire != 0 {
		wires[peer] = wire
	}
	s, _, _ = reduce(s, snapshotMsg(deskSnapshot{
		labels:       map[string]string{"Mina": peer},
		focused:      true,
		focusedPeer:  peer,
		focusedLines: []string{"peer: hello"},
		liveIDs:      map[string]ConvID{peer: "req-mina"},
		liveWires:    wires,
		liveResume:   map[string]bool{peer: resume},
		liveNotes:    notes,
	}))
	s.active = viewRef{kind: viewLive, id: peer}
	return s
}

func writeOrCompareGolden(t *testing.T, name, plain string) {
	t.Helper()
	dir := filepath.Join("testdata", "golden")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, []byte(plain), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing golden %s: %v", path, err)
	}
	if string(want) != plain {
		t.Fatalf("golden mismatch %s\n got:\n%s\nwant:\n%s", path, plain, want)
	}
}

func TestGoldenLiveCryptoBadgesAndNotices(t *testing.T) {
	peer := "Q2x7Lm9pR4tV8sN1cB6yH3kD5fG0jA2eU7wZ9xP4qTs"
	cases := []struct {
		name  string
		wire  byte
		notes []string
		want  []string
	}{
		{
			name: "live_hybrid_80x24.golden",
			wire: session.WireVersionV3,
			want: []string{"wire-v3 · hybrid X25519+ML-KEM-1024 · live", "v3"},
		},
		{
			name: "live_classical_80x24.golden",
			wire: session.WireVersion,
			want: []string{"wire-v2 · classical X25519 · live", "v2"},
		},
		{
			name:  "live_fallback_notice_80x24.golden",
			wire:  session.WireVersion,
			notes: []string{session.ClassicalFallbackNotice},
			want:  []string{"wire-v2 · classical X25519 · live", "Classical fallback", "ML-KEM-1024"},
		},
		{
			name:  "live_v3_warning_80x24.golden",
			notes: []string{session.V3HandshakeWarning},
			want:  []string{"wire-v3 reply failed", "classical retry refused"},
		},
		{
			name:  "live_strict_refusal_80x24.golden",
			notes: []string{session.StrictPQOnlyReason},
			want:  []string{"peer did not complete wire-v3", "this client refuses", "classical wire-v2"},
		},
	}
	for _, tc := range cases {
		s := liveDeskScreen(peer, tc.wire, false, tc.notes)
		if tc.wire == 0 {
			s.phase = phaseLobby
			s.active = viewRef{}
			s, _, _ = reduce(s, snapshotMsg(deskSnapshot{
				ownKey:    peer,
				connected: true,
				liveNotes: tc.notes,
			}))
			s.lines = []string{"connect failed"}
		}
		plain := ansi.Strip(s.View())
		for _, want := range tc.want {
			if !strings.Contains(plain, want) {
				t.Fatalf("%s missing %q in %q", tc.name, want, plain)
			}
		}
		writeOrCompareGolden(t, tc.name, plain)
	}
}

func TestResumedLiveSessionKeepsCryptoBadge(t *testing.T) {
	peer := testPublic(t)
	hybrid := ansi.Strip(liveDeskScreen(peer, session.WireVersionV3, true, nil).View())
	if !strings.Contains(hybrid, "wire-v3 · hybrid X25519+ML-KEM-1024 · reconnecting") {
		t.Fatalf("hybrid resume %q", hybrid)
	}
	classic := ansi.Strip(liveDeskScreen(peer, session.WireVersion, true, nil).View())
	if !strings.Contains(classic, "wire-v2 · classical X25519 · reconnecting") {
		t.Fatalf("classical resume %q", classic)
	}
}

func TestDeskClassicalNoticeOncePerPeer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := testPinApp(t)
	a.ctx = ctx
	a.cancel = cancel
	a.maxChats = 4
	a.deskCh = make(chan tea.Msg, 16)
	a.initRegistry()
	a.gate.SetLivePolicy(conv.LivePolicy{
		Say: func(text string) { a.sayLive(text) },
	})

	peer := testPublic(t)
	completeClassicalLive(t, a.gate, "req-notice-1", peer)
	completeClassicalLive(t, a.gate, "req-notice-2", peer)

	deadline := time.Now().Add(time.Second)
	var snap deskSnapshot
	for time.Now().Before(deadline) {
		snap = a.captureDeskSnapshot()
		if len(snap.liveNotes) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(snap.liveNotes) != 1 || snap.liveNotes[0] != session.ClassicalFallbackNotice {
		t.Fatalf("desk notes %v", snap.liveNotes)
	}

	s := newScreen(nil)
	s.phase = phaseChat
	s.width, s.height = 80, 24
	s.ascii = false
	s.noColor = true
	s, _, _ = reduce(s, snapshotMsg(snap))
	plain := ansi.Strip(s.View())
	if strings.Count(plain, "Classical fallback") != 1 {
		t.Fatalf("notice count in %q", plain)
	}
}

func TestLineModeShowsLiveHandshakeNotices(t *testing.T) {
	out := &lockedBuffer{}
	a := &app{out: out}
	a.sayLive(session.ClassicalFallbackNotice)
	a.sayLive(session.V3HandshakeWarning)
	a.sayLive(session.StrictPQOnlyReason)
	got := out.String()
	for _, want := range []string{session.ClassicalFallbackNotice, session.V3HandshakeWarning, session.StrictPQOnlyReason} {
		if !strings.Contains(got, want) {
			t.Fatalf("line mode missing %q in %q", want, got)
		}
	}
}

func TestHelpMentionsLivePQOnly(t *testing.T) {
	text := surfaceHelp()
	for _, want := range []string{"--live-pq-only", "SURFACE_LIVE_PQ_ONLY"} {
		if !strings.Contains(text, want) {
			t.Fatalf("help missing %q\n%s", want, text)
		}
	}
	help := strings.Join(helpLines(false), "\n")
	if !strings.Contains(help, "SURFACE_LIVE_PQ_ONLY") || !strings.Contains(help, "wire-v3") {
		t.Fatalf("desk help %q", help)
	}
}

func completeClassicalLive(t *testing.T, g *conv.Gate, id, peer string) {
	t.Helper()
	raw, _ := testHandshake(t)
	listener := conv.NewGate(nil)
	g.Remember(id, "caller", "target", "caller-id", peer, raw)
	listener.Remember(id, "caller", "target", "caller-id", peer, raw)
	client, server := transport.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	ctx := context.Background()
	errCh := make(chan error, 1)
	go func() {
		_, err := listener.Take(ctx, server, time.Time{}, time.Time{}, func(*session.Session) {})
		errCh <- err
	}()
	if _, err := g.DialAdmittedV2(ctx, client, id, "caller", "target", "caller-id", peer, raw); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}
