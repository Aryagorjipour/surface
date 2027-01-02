package main

import (
	"context"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestViewUsesSnapshotNotLiveApp(t *testing.T) {
	a := &app{myKey: "alice", labels: map[string]string{"bob": testPublic(t)}}
	s := newScreen(nil)
	s.width, s.height = 80, 24
	key := a.labels["bob"]
	s, _, _ = applyNote(s, note{kind: noteLookup, key: key, state: "available", address: "1"})
	s, _, _ = reduce(s, snapshotMsg(deskSnapshot{
		labels: map[string]string{"bob": key},
	}))
	a.labels["bob"] = testPublic(t)
	view := s.View()
	if !strings.Contains(view, "bob") {
		t.Fatalf("view %q", view)
	}
	s.app = a
	view = s.View()
	if !strings.Contains(view, "bob") {
		t.Fatalf("view followed live labels %q", view)
	}
}

func TestSnapshotMsgFeedsLimitAndChat(t *testing.T) {
	s := newScreen(nil)
	s.phase = phaseChat
	s.width, s.height = 80, 24
	peer := testPublic(t)
	next, _, _ := reduce(s, snapshotMsg(deskSnapshot{
		labels:       map[string]string{"mina": peer},
		focused:      true,
		focusedPeer:  peer,
		focusedLines: []string{"peer: hello from snapshot"},
		limitText:    "approaching chat limit",
		limitLevel:   toastWarn,
		liveIDs:      map[string]ConvID{peer: "req-mina"},
		statusLines:  []string{"  req-mina mina live"},
	}))
	view := next.View()
	if !strings.Contains(view, "hello from snapshot") {
		t.Fatalf("chat %q", view)
	}
	if !strings.Contains(view, "mina") {
		t.Fatalf("header %q", view)
	}
	if !strings.Contains(view, "approaching chat limit") {
		t.Fatalf("limit %q", view)
	}
	if next.liveIDFor(peer) != "req-mina" {
		t.Fatalf("live %q", next.liveIDFor(peer))
	}
}

func TestReduceCopiesToastSlice(t *testing.T) {
	s := newScreen(nil)
	s, _, _ = applyNote(s, note{kind: noteToast, level: toastInfo, text: "one"})
	s, _, _ = applyNote(s, note{kind: noteToast, level: toastInfo, text: "two"})
	prev := s.toasts
	next := s.dropToast(s.toasts[0].id)
	if len(prev) != 2 {
		t.Fatalf("previous mutated %d", len(prev))
	}
	if len(next.toasts) != 1 || next.toasts[0].text != "two" {
		t.Fatalf("next %+v", next.toasts)
	}
}

func TestPrintlnGoesToTranscriptNotWarnToast(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &app{deskCh: make(chan tea.Msg, 2), ctx: ctx}
	a.println("channel list", "news")
	got := (<-a.deskCh).(note)
	if got.kind != noteText || got.level == toastWarn {
		t.Fatalf("note %#v", got)
	}
	s := newScreen(nil)
	s, _, _ = applyNote(s, got)
	if len(s.toasts) != 0 {
		t.Fatalf("toasts %+v", s.toasts)
	}
	if !strings.Contains(strings.Join(s.lines, "\n"), "channel list news") {
		t.Fatalf("lines %v", s.lines)
	}
}

func TestWarnToastStillUsedForExplicitWarnings(t *testing.T) {
	s := newScreen(nil)
	s, _, _ = applyNote(s, note{kind: noteToast, level: toastWarn, text: "traversal failed"})
	if len(s.toasts) != 1 || s.toasts[0].level != toastWarn {
		t.Fatalf("toasts %+v", s.toasts)
	}
}

func TestViewDoesNotReadRegistry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &app{ctx: ctx, cancel: cancel, maxChats: 4, myKey: "alice"}
	a.initRegistry()
	_ = attachPipe(t, a.registry, "req-bob", "bob")
	s := newScreen(nil)
	s.phase = phaseChat
	s.width, s.height = 80, 24
	s, _, _ = reduce(s, snapshotMsg(deskSnapshot{
		focused:      true,
		focusedPeer:  "bob",
		focusedLines: []string{"peer: frozen"},
		liveIDs:      map[string]ConvID{"bob": "req-bob"},
	}))
	s.app = a
	view := s.View()
	if !strings.Contains(view, "frozen") {
		t.Fatalf("view %q", view)
	}
	if strings.Contains(view, "approaching chat limit") || strings.Contains(view, "chat limit reached") {
		t.Fatalf("view read live limit %q", view)
	}
}
