package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	tea "github.com/charmbracelet/bubbletea"
)

const testPasteKey = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"

func key(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "ctrl+c":
		return tea.KeyMsg{Type: tea.KeyCtrlC}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "backspace":
		return tea.KeyMsg{Type: tea.KeyBackspace}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	default:
		return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
	}
}

func TestInviteAcceptAndReject(t *testing.T) {
	s := newScreen(nil)
	s, _, _ = applyNote(s, note{kind: noteInvite, key: "alice", id: "req-1"})
	if len(s.rows) != 1 || s.rows[0].key != "alice" || s.rows[0].invite != "req-1" {
		t.Fatalf("row %+v", s.rows)
	}
	if len(s.toasts) != 1 || !strings.Contains(s.toasts[0].text, "incoming request from alice") {
		t.Fatalf("toast %+v", s.toasts)
	}
	if strings.Contains(strings.Join(s.lines, "\n"), "incoming request from alice") {
		t.Fatalf("invite leaked into transcript %v", s.lines)
	}
	_, in, _ := reduce(s, key("a"))
	if in.line != "accept req-1" {
		t.Fatalf("accept %q", in.line)
	}
	_, in, _ = reduce(s, key("r"))
	if in.line != "reject req-1" {
		t.Fatalf("reject %q", in.line)
	}
}

func TestEnterConnectsSelectedPeer(t *testing.T) {
	s := newScreen(nil)
	s, _, _ = applyNote(s, note{kind: noteLookup, key: "bob", state: "available", address: "127.0.0.1:9002", text: "peer: bob"})
	next, in, _ := reduce(s, key("enter"))
	if in.line != "connect bob" {
		t.Fatalf("line %q", in.line)
	}
	if next.phase != phaseConnecting {
		t.Fatalf("phase %d", next.phase)
	}
}

func TestEnterFocusesLiveChat(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &app{ctx: ctx, cancel: cancel, maxChats: 4}
	a.initRegistry()
	_ = attachPipe(t, a.registry, "req-bob", "bob")
	s := newScreen(a)
	s.phase = phaseChat
	s, _, _ = applyNote(s, note{kind: noteLookup, key: "bob", state: "available", address: "127.0.0.1:9", text: "peer: bob"})
	_, in, _ := reduce(s, key("enter"))
	if in.line != "/focus req-bob" {
		t.Fatalf("line %q", in.line)
	}
}

func TestChatEnterSendsTheLine(t *testing.T) {
	s := newScreen(nil)
	s.phase = phaseChat
	s.focus = focusCompose
	s.compose = "hello from alice"
	s.cursor = len([]rune(s.compose))
	_, in, _ := reduce(s, key("enter"))
	if in.line != "hello from alice" {
		t.Fatalf("line %q", in.line)
	}
	s.compose = "/quit"
	s.cursor = len("/quit")
	_, in, _ = reduce(s, key("enter"))
	if in.line != "/quit" {
		t.Fatalf("quit line %q", in.line)
	}
}

func TestLobbyComposeKeepsCommands(t *testing.T) {
	s := newScreen(nil)
	s.focus = focusCompose
	s.compose = "lookup bob"
	s.cursor = len(s.compose)
	_, in, _ := reduce(s, key("enter"))
	if in.line != "lookup bob" {
		t.Fatalf("line %q", in.line)
	}
}

func TestComposeKeepsSpaces(t *testing.T) {
	s := newScreen(nil)
	s.focus = focusCompose
	for _, ch := range []string{"h", "i", " ", "b", "o", "b"} {
		s, _, _ = reduce(s, key(ch))
	}
	if s.compose != "hi bob" {
		t.Fatalf("compose %q", s.compose)
	}
}

func TestPeerAndSelfLines(t *testing.T) {
	s := newScreen(nil)
	s, _, _ = applyNote(s, note{kind: noteSelf, text: "hello from alice"})
	s, _, _ = applyNote(s, note{kind: notePeer, text: "hello from bob"})
	got := strings.Join(s.lines, "\n")
	if !strings.Contains(got, "you: hello from alice") || !strings.Contains(got, "peer: hello from bob") {
		t.Fatalf("lines %v", s.lines)
	}
}

func TestQuitKeys(t *testing.T) {
	s := newScreen(nil)
	_, in, _ := reduce(s, key("q"))
	if in.line != "quit" {
		t.Fatalf("quit %q", in.line)
	}
	s.phase = phaseChat
	_, in, _ = reduce(s, key("q"))
	if in.quit || in.line != "" {
		t.Fatalf("chat q %+v", in)
	}
	_, in, _ = reduce(s, key("ctrl+c"))
	if !in.quit {
		t.Fatal("ctrl+c")
	}
}

func TestScrollKeepsLines(t *testing.T) {
	s := newScreen(nil)
	s.height = 13
	s.focus = focusScroll
	for i := 0; i < 20; i++ {
		s = s.addLine("line")
	}
	before := len(s.lines)
	s.follow = true
	next, _, _ := reduce(s, key("k"))
	if len(next.lines) != before {
		t.Fatalf("len %d", len(next.lines))
	}
	if next.follow {
		t.Fatal("still following")
	}
	view := next.View()
	if !strings.Contains(view, "line") {
		t.Fatalf("view %s", view)
	}
}

func TestPhaseClearsHint(t *testing.T) {
	s := newScreen(nil)
	s.hint = "connecting"
	s.phase = phaseConnecting
	s, _, _ = applyNote(s, note{kind: notePhase, phase: phaseChat})
	if !strings.Contains(s.statusText(), "compose") && !strings.Contains(s.statusText(), "chat") {
		t.Fatalf("status %q", s.statusText())
	}
	s, _, _ = applyNote(s, note{kind: notePhase, phase: phaseLobby})
	if !strings.Contains(s.statusText(), "list") {
		t.Fatalf("status %q", s.statusText())
	}
}

func TestDeskSayKeepsPrintlnSpaces(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &app{deskCh: make(chan tea.Msg, 2), ctx: ctx}
	a.say("accepted — dialing", "127.0.0.1:9002")
	a.println("connect error:", "too many requests")
	first := (<-a.deskCh).(note)
	second := (<-a.deskCh).(note)
	if first.kind != noteToast || first.level != toastInfo {
		t.Fatalf("say note %#v", first)
	}
	if first.text != "accepted — dialing 127.0.0.1:9002" {
		t.Fatalf("say %q", first.text)
	}
	if second.kind != noteText {
		t.Fatalf("println note %#v", second)
	}
	if second.text != "connect error: too many requests" {
		t.Fatalf("println %q", second.text)
	}
}

func TestDiscardWhenTerminal(t *testing.T) {
	var buf bytes.Buffer
	if discardWhenTerminal(&buf, true) != io.Discard {
		t.Fatal("terminal stderr")
	}
	if discardWhenTerminal(&buf, false) != &buf {
		t.Fatal("redirected stderr")
	}
	if discardWhenTerminal(nil, false) != io.Discard {
		t.Fatal("nil stderr")
	}
}

func TestClearInvite(t *testing.T) {
	s := newScreen(nil)
	s, _, _ = applyNote(s, note{kind: noteInvite, key: "alice", id: "req-1"})
	s, _, _ = applyNote(s, note{kind: noteClear, id: "req-1"})
	if s.rows[0].invite != "" {
		t.Fatalf("invite %q", s.rows[0].invite)
	}
}

func TestToastEnqueueExpireAndDismiss(t *testing.T) {
	s := newScreen(nil)
	s, _, cmd := applyNote(s, note{kind: noteToast, level: toastSuccess, text: "connected"})
	if len(s.toasts) != 1 || s.toasts[0].text != "connected" || cmd == nil {
		t.Fatalf("toast %+v cmd %v", s.toasts, cmd)
	}
	s, _, _ = applyNote(s, note{kind: noteToast, level: toastInfo, text: "connected"})
	if len(s.toasts) != 1 {
		t.Fatalf("coalesce %d", len(s.toasts))
	}
	s, _, _ = reduce(s, key("esc"))
	if len(s.toasts) != 0 {
		t.Fatalf("esc dismiss %d", len(s.toasts))
	}
	s, _, _ = applyNote(s, note{kind: noteToast, level: toastWarn, text: "traversal failed"})
	id := s.toasts[0].id
	s, _, _ = reduce(s, toastExpired{id: id})
	if len(s.toasts) != 0 {
		t.Fatalf("expire left %d", len(s.toasts))
	}
}

func TestToastDoesNotEnterTranscript(t *testing.T) {
	s := newScreen(nil)
	before := len(s.lines)
	s, _, _ = applyNote(s, note{kind: noteToast, level: toastInfo, text: "chat ended"})
	if len(s.lines) != before {
		t.Fatalf("lines grew %v", s.lines)
	}
	if len(s.toasts) != 1 {
		t.Fatalf("toasts %d", len(s.toasts))
	}
}

func TestMouseWheelScrollsChat(t *testing.T) {
	s := newScreen(nil)
	s.width = 80
	s.height = 24
	s.focus = focusCompose
	for i := 0; i < 30; i++ {
		s = s.addLine("line")
	}
	s.follow = true
	s = s.stick()
	before := s.top
	_, _, leftW, _, _ := s.geom()
	next, _, _ := reduce(s, tea.MouseMsg{
		X:      leftW + 2,
		Y:      2,
		Action: tea.MouseActionPress,
		Button: tea.MouseButtonWheelUp,
	})
	if next.top >= before {
		t.Fatalf("top %d want less than %d", next.top, before)
	}
	if next.focus != focusCompose {
		t.Fatalf("focus %d", next.focus)
	}
	if next.follow {
		t.Fatal("still following")
	}
}

func TestMouseClickSelectsPeer(t *testing.T) {
	s := newScreen(nil)
	s.width = 80
	s.height = 24
	s, _, _ = applyNote(s, note{kind: noteLookup, key: "alice", state: "available", address: "1"})
	s, _, _ = applyNote(s, note{kind: noteLookup, key: "bob", state: "available", address: "2"})
	s.sel = 0
	s.focus = focusPeers
	next, _, _ := reduce(s, tea.MouseMsg{
		X:      1,
		Y:      3,
		Action: tea.MouseActionPress,
		Button: tea.MouseButtonLeft,
	})
	if next.focus != focusPeers {
		t.Fatalf("focus %d", next.focus)
	}
	if next.sel != 2 {
		t.Fatalf("sel %d", next.sel)
	}
}

func TestMouseClickDismissesToast(t *testing.T) {
	s := newScreen(nil)
	s.width = 80
	s.height = 24
	s, _, _ = applyNote(s, note{kind: noteToast, level: toastInfo, text: "hello"})
	width, _, _, _, body := s.geom()
	next, _, _ := reduce(s, tea.MouseMsg{
		X:      width - 1,
		Y:      body - 1,
		Action: tea.MouseActionPress,
		Button: tea.MouseButtonLeft,
	})
	if len(next.toasts) != 0 {
		t.Fatalf("toasts left %+v", next.toasts)
	}
}

func TestLimitWarning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &app{ctx: ctx, cancel: cancel, maxChats: 4}
	a.initRegistry()
	s := newScreen(a)
	var open []*Conversation
	for i, peer := range []string{"ann", "bea", "cam"} {
		open = append(open, attachPipe(t, a.registry, ConvID("w"+string(rune('a'+i))), peer))
	}
	s = s.refreshSnapshot()
	view := s.View()
	if !strings.Contains(view, "approaching chat limit") || strings.Contains(view, "chat limit reached") {
		t.Fatalf("view %q toasts %v", view, a.limitToasts)
	}
	if len(a.limitToasts) != 0 {
		t.Fatalf("toast %v", a.limitToasts)
	}
	open = append(open, attachPipe(t, a.registry, "wd", "dee"))
	s = s.refreshSnapshot()
	view = s.View()
	if !strings.Contains(view, "chat limit reached") || len(a.limitToasts) != 1 || a.limitToasts[0] != "chat limit reached" {
		t.Fatalf("view %q toasts %v", view, a.limitToasts)
	}
	before := a.registry.Len()
	stdout := captureStdout(t, func() {
		if err := a.handleLine("connect extra"); err != nil {
			t.Fatal(err)
		}
	})
	if a.registry.Len() != before || !strings.Contains(stdout, "new chats are blocked") {
		t.Fatalf("len %d out %q", a.registry.Len(), stdout)
	}
	if err := a.setSessionLimit(2); err != nil {
		t.Fatal(err)
	}
	s = s.refreshSnapshot()
	view = s.View()
	if !strings.Contains(view, "open chats stay open; new chats are blocked") {
		t.Fatalf("view %q", view)
	}
	if a.limitToasts[len(a.limitToasts)-1] != "open chats stay open; new chats are blocked" {
		t.Fatalf("toasts %v", a.limitToasts)
	}
	if err := a.setSessionLimit(6); err != nil {
		t.Fatal(err)
	}
	s = s.refreshSnapshot()
	view = s.View()
	if strings.Contains(view, "approaching chat limit") || strings.Contains(view, "chat limit reached") {
		t.Fatalf("view %q", view)
	}
	open[0].Stop()
	waitGone(t, a.registry, open[0].ID())
	_ = a.setSessionLimit(4)
	for a.registry.Len() > 1 {
		open[a.registry.Len()-1].Stop()
		time.Sleep(20 * time.Millisecond)
	}
	if err := a.setSessionLimit(1); err != nil {
		t.Fatal(err)
	}
	s = s.refreshSnapshot()
	view = s.View()
	if strings.Contains(view, "approaching chat limit") || !strings.Contains(view, "chat limit reached") {
		t.Fatalf("limit 1 view %q", view)
	}
}

func pasteKey(s string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s), Paste: true}
}

func TestComposePastePubkey(t *testing.T) {
	if len(testPasteKey) != 43 {
		t.Fatalf("fixture length %d", len(testPasteKey))
	}
	s := newScreen(nil)
	s.focus = focusCompose
	s, _, _ = reduce(s, pasteKey(testPasteKey))
	if s.compose != testPasteKey {
		t.Fatalf("compose %q", s.compose)
	}
}

func TestComposePasteFederatedAddress(t *testing.T) {
	addr := testPasteKey + "@https://connector.example"
	s := newScreen(nil)
	s.focus = focusCompose
	s, _, _ = reduce(s, pasteKey(addr))
	if s.compose != addr {
		t.Fatalf("compose %q", s.compose)
	}
}

func TestComposePasteStripsTrailingNewlines(t *testing.T) {
	s := newScreen(nil)
	s.focus = focusCompose
	s, _, _ = reduce(s, pasteKey(testPasteKey+"\r\n\n"))
	if s.compose != testPasteKey {
		t.Fatalf("compose %q", s.compose)
	}
	s, _, _ = reduce(s, pasteKey("lookup\nbob\x00"))
	if s.compose != testPasteKey+"lookup bob" {
		t.Fatalf("sanitized %q", s.compose)
	}
}

func TestWrapTextWordAndCharacter(t *testing.T) {
	got := wrapText("hello wide world", 10)
	if strings.Join(got, "|") != "hello wide|world" {
		t.Fatalf("word wrap %q", got)
	}
	token := strings.Repeat("k", 25)
	got = wrapText(token, 10)
	if len(got) != 3 || got[0] != strings.Repeat("k", 10) || got[2] != strings.Repeat("k", 5) {
		t.Fatalf("char wrap %q", got)
	}
	for _, line := range got {
		if len([]rune(line)) > 10 {
			t.Fatalf("overflow %q", line)
		}
	}
}

func TestWrapChatPreservesRole(t *testing.T) {
	cells := wrapChatLines([]string{"you: hello from a very long local line that must wrap"}, 16)
	if len(cells) < 2 {
		t.Fatalf("cells %+v", cells)
	}
	for _, cell := range cells {
		if cell.role != "you" {
			t.Fatalf("role %+v", cells)
		}
		if len([]rune(cell.text)) > 16 {
			t.Fatalf("width %+v", cells)
		}
	}
	cells = wrapChatLines([]string{"peer: hello from a very long remote line that must wrap"}, 16)
	for _, cell := range cells {
		if cell.role != "peer" {
			t.Fatalf("peer role %+v", cells)
		}
	}
}

func TestWrapAndScrollAtTerminalSizes(t *testing.T) {
	sizes := [][2]int{{46, 13}, {80, 24}, {120, 40}}
	for _, size := range sizes {
		s := newScreen(nil)
		s.width, s.height = size[0], size[1]
		s.focus = focusScroll
		_, _, _, rightW, _ := s.geom()
		long := "startup help " + strings.Repeat("command ", 20) + testPasteKey
		s.lines = []string{long, "you: " + strings.Repeat("hello ", 18), "peer: " + testPasteKey + "@https://connector.example/path"}
		wrapped := s.wrappedChat(rightW)
		if len(wrapped) <= len(s.lines) {
			t.Fatalf("%dx%d expected wrap, got %d from %d width %d", size[0], size[1], len(wrapped), len(s.lines), rightW)
		}
		for _, cell := range wrapped {
			if len([]rune(cell.text)) > rightW {
				t.Fatalf("%dx%d overflow %q", size[0], size[1], cell.text)
			}
		}
		view := s.View()
		if !strings.Contains(view, "startup help") {
			t.Fatalf("%dx%d view missing wrapped help", size[0], size[1])
		}
		for i := 0; i < 80; i++ {
			s = s.addLine("line " + strings.Repeat("wrapme ", 8))
		}
		s.follow = true
		s = s.stick()
		wantTop := s.chatLen() - s.chatViewHeight()
		if wantTop < 0 {
			wantTop = 0
		}
		if s.top != wantTop {
			t.Fatalf("%dx%d follow top %d want %d", size[0], size[1], s.top, wantTop)
		}
		before := s.top
		next, _, _ := reduce(s, tea.KeyMsg{Type: tea.KeyPgUp})
		if next.top >= before && before > 0 {
			t.Fatalf("%dx%d pgup top %d from %d", size[0], size[1], next.top, before)
		}
		next, _, _ = reduce(next, tea.KeyMsg{Type: tea.KeyPgDown})
		if next.top < before && before > 0 {
			t.Fatalf("%dx%d pgdown top %d from %d", size[0], size[1], next.top, before)
		}
		next, _, _ = reduce(s, key("g"))
		if next.top != 0 || next.follow {
			t.Fatalf("%dx%d g %+v", size[0], size[1], next)
		}
		next, _, _ = reduce(s, key("G"))
		if !next.follow || next.top != wantTop {
			t.Fatalf("%dx%d G top %d follow %v", size[0], size[1], next.top, next.follow)
		}
		s.follow = true
		s = s.stick()
		_, _, leftW, _, _ := s.geom()
		wheeled, _, _ := reduce(s, tea.MouseMsg{
			X:      leftW + 2,
			Y:      2,
			Action: tea.MouseActionPress,
			Button: tea.MouseButtonWheelUp,
		})
		if wheeled.top >= s.top {
			t.Fatalf("%dx%d wheel top %d want < %d", size[0], size[1], wheeled.top, s.top)
		}
	}
}

func TestPeerPaneShowsLabelAndShortKey(t *testing.T) {
	key := testPublic(t)
	a := &app{myKey: "alice", pinsRoot: t.TempDir(), labels: map[string]string{"bob": key}}
	s := newScreen(a)
	s.width, s.height = 80, 24
	s, _, _ = applyNote(s, note{kind: noteLookup, key: key, state: "available", address: "127.0.0.1:9"})
	_, _, leftW, _, body := s.geom()
	rows := s.peerLines(leftW, body)
	joined := strings.Join(rows, "\n")
	if !strings.Contains(joined, "bob") || (!strings.Contains(joined, "?") && !strings.Contains(joined, "[?]")) {
		t.Fatalf("labeled row %q", joined)
	}
	if strings.Contains(joined, key) {
		t.Fatalf("raw key leaked %q", joined)
	}

	unlabeled := testPublic(t)
	s = newScreen(nil)
	s.width, s.height = 46, 13
	s, _, _ = applyNote(s, note{kind: noteLookup, key: unlabeled, state: "available", address: "1"})
	_, _, leftW, _, body = s.geom()
	rows = s.peerLines(leftW, body)
	joined = strings.Join(rows, "\n")
	short := shortKey(unlabeled)
	if !strings.Contains(joined, "?") && !strings.Contains(joined, "[?]") {
		t.Fatalf("short row %q missing verification", joined)
	}
	if !strings.Contains(joined, short[:4]) {
		t.Fatalf("short row %q want prefix of %s", joined, short)
	}
	if strings.Contains(joined, unlabeled) {
		t.Fatalf("full key in pane %q", joined)
	}
	s.width, s.height = 80, 24
	_, _, leftW, _, body = s.geom()
	rows = s.peerLines(leftW, body)
	joined = strings.Join(rows, "\n")
	if (!strings.Contains(joined, "?") && !strings.Contains(joined, "[?]")) || strings.Contains(joined, unlabeled) {
		t.Fatalf("wide short row %q", joined)
	}
}

func TestPeerActionsKeepFullKey(t *testing.T) {
	pub := testPublic(t)
	a := &app{myKey: "alice", pinsRoot: t.TempDir(), labels: map[string]string{"bob": pub}}
	s := newScreen(a)
	s, _, _ = applyNote(s, note{kind: noteLookup, key: pub, state: "available", address: "127.0.0.1:9"})
	_, in, _ := reduce(s, key("enter"))
	if in.line != "connect "+pub {
		t.Fatalf("connect %q", in.line)
	}
	s, _, _ = applyNote(s, note{kind: noteInvite, key: pub, id: "req-9"})
	_, in, _ = reduce(s, key("a"))
	if in.line != "accept req-9" {
		t.Fatalf("accept %q", in.line)
	}
	_, in, _ = reduce(s, key("r"))
	if in.line != "reject req-9" {
		t.Fatalf("reject %q", in.line)
	}
}

func TestLookupConnectAndInviteDisplay(t *testing.T) {
	key := testPublic(t)
	a := &app{myKey: "alice", pinsRoot: t.TempDir(), labels: map[string]string{"bob": key}}
	p := &peer{Key: key, Identity: key, State: "available", Address: "127.0.0.1:9"}
	line := a.lookupLine(p)
	want := "peer: bob (" + shortKey(key) + ") available 127.0.0.1:9"
	if line != want {
		t.Fatalf("lookup %q want %q", line, want)
	}
	if strings.Contains(line, key) {
		t.Fatalf("raw key in lookup %q", line)
	}
	unlabeled := testPublic(t)
	plain := (&app{}).lookupLine(&peer{Key: unlabeled, Identity: unlabeled, State: "available", Address: "127.0.0.1:9"})
	wantPlain := "peer: " + shortKey(unlabeled) + " available 127.0.0.1:9"
	if plain != wantPlain {
		t.Fatalf("unlabeled lookup %q want %q", plain, wantPlain)
	}
	if strings.Contains(plain, unlabeled) {
		t.Fatalf("raw key in unlabeled lookup %q", plain)
	}
	if got := a.displayPeer(key); got != "bob" {
		t.Fatalf("connect display %q", got)
	}

	s := newScreen(a)
	s, _, _ = applyNote(s, note{kind: noteInvite, key: key, id: "req-2"})
	if len(s.toasts) != 1 || !strings.Contains(s.toasts[0].text, "incoming request from bob") {
		t.Fatalf("labeled invite %+v", s.toasts)
	}
	if s.rows[0].key != key {
		t.Fatalf("invite row key %q", s.rows[0].key)
	}

	other := testPublic(t)
	s = newScreen(nil)
	s, _, _ = applyNote(s, note{kind: noteInvite, key: other, id: "req-3"})
	if len(s.toasts) != 1 || !strings.Contains(s.toasts[0].text, "incoming request from "+shortKey(other)) {
		t.Fatalf("short invite %+v", s.toasts)
	}
	if strings.Contains(s.toasts[0].text, other) {
		t.Fatalf("raw invite %q", s.toasts[0].text)
	}
	if !session.ValidPublic(other) {
		t.Fatal("fixture")
	}
}

func TestChatHeaderUsesPeerLabel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	key := testPublic(t)
	a := &app{ctx: ctx, cancel: cancel, maxChats: 4, myKey: "alice", pinsRoot: t.TempDir(), labels: map[string]string{"bob": key}}
	a.initRegistry()
	_ = attachPipe(t, a.registry, "req-bob", key)
	s := newScreen(a)
	s.phase = phaseChat
	s.width, s.height = 80, 24
	_, _, _, rightW, body := s.geom()
	cells := s.chatLines(rightW, body)
	if !strings.Contains(cells[0].text, "bob") {
		t.Fatalf("header %q", cells[0].text)
	}
	status := a.displayStatusLine("  req-bob " + key + " live")
	if !strings.Contains(status, "bob") || strings.Contains(status, key) {
		t.Fatalf("status %q", status)
	}
}
