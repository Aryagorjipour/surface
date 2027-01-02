package main

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func TestNewScreenHasEmptyTranscriptAndOnboarding(t *testing.T) {
	s := newScreen(nil)
	if len(s.lines) != 0 {
		t.Fatalf("seeded lines %v", s.lines)
	}
	s.snap.ownKey = "Q2x7Lm9pR4tV8sN1cB6yH3kD5fG0jA2eU7wZ9xP4qTs"
	s.myKey = "alice"
	s.width, s.height = 80, 24
	s.noColor = true
	view := ansi.Strip(s.View())
	if !strings.Contains(view, s.snap.ownKey) {
		t.Fatalf("missing full key %q", view)
	}
	if strings.Contains(view, "alice@") || strings.Contains(view, "<pubkey>@") {
		t.Fatalf("federated address in onboarding %q", view)
	}
	if strings.Contains(view, "commands: lookup") {
		t.Fatalf("old command wall %q", view)
	}
}

func TestOnboardingPrefillDoesNotSubmit(t *testing.T) {
	s := newScreen(nil)
	s.snap.ownKey = testPublic(t)
	next, in, _ := reduce(s, key("1"))
	if in.line != "" {
		t.Fatalf("submitted %q", in.line)
	}
	if next.compose != "connect " || next.focus != focusCompose {
		t.Fatalf("prefill %+v", next)
	}
	next.compose = "keep"
	next.cursor = 4
	next.focus = focusPeers
	kept, in, _ := reduce(next, key("2"))
	if in.line != "" || kept.compose != "keep" {
		t.Fatalf("draft overwritten %q %q", kept.compose, in.line)
	}
	if !strings.Contains(kept.hint, "Ctrl+U") {
		t.Fatalf("hint %q", kept.hint)
	}
}

func TestHelpOverlayRestoresFocusAndDraft(t *testing.T) {
	s := newScreen(nil)
	s.focus = focusCompose
	s.compose = "draft"
	s.cursor = 5
	s.lines = []string{"hello"}
	opened, _, _ := reduce(s, tea.KeyMsg{Type: tea.KeyF1})
	if opened.modal != modalHelp {
		t.Fatal("f1")
	}
	if len(opened.lines) != 1 || opened.lines[0] != "hello" {
		t.Fatalf("transcript changed %v", opened.lines)
	}
	closed, _, _ := reduce(opened, key("esc"))
	if closed.modal != modalNone || closed.focus != focusCompose || closed.compose != "draft" {
		t.Fatalf("restore %+v", closed)
	}
	s.focus = focusPeers
	help, _, _ := reduce(s, key("?"))
	if help.modal != modalHelp {
		t.Fatal("? help")
	}
	fresh := newScreen(nil)
	fresh.focus = focusCompose
	typed, _, _ := reduce(fresh, key("?"))
	if typed.modal != modalNone || typed.compose != "?" {
		t.Fatalf("compose ? %+v", typed)
	}
}

func TestDetailsOverlayFromF2(t *testing.T) {
	s := newScreen(nil)
	s.snap.ownKey = testPublic(t)
	s.focus = focusCompose
	opened, _, _ := reduce(s, tea.KeyMsg{Type: tea.KeyF2})
	if opened.modal != modalDetails {
		t.Fatal("details")
	}
	closed, _, _ := reduce(opened, key("esc"))
	if closed.focus != focusCompose {
		t.Fatalf("focus %d", closed.focus)
	}
}

func TestTabCycleAndEscPrecedence(t *testing.T) {
	s := newScreen(nil)
	s, _, _ = reduce(s, key("tab"))
	if s.focus != focusScroll {
		t.Fatalf("tab1 %d", s.focus)
	}
	s, _, _ = reduce(s, key("tab"))
	if s.focus != focusCompose {
		t.Fatalf("tab2 %d", s.focus)
	}
	s, _, _ = reduce(s, key("tab"))
	if s.focus != focusPeers {
		t.Fatalf("tab3 %d", s.focus)
	}
	s.focus = focusCompose
	s.compose = "draft"
	s, _, _ = applyNote(s, note{kind: noteToast, level: toastInfo, text: "hello"})
	s, _, _ = reduce(s, key("esc"))
	if s.focus != focusPeers || s.compose != "draft" {
		t.Fatalf("esc compose %+v", s)
	}
	s, _, _ = reduce(s, key("esc"))
	if len(s.toasts) != 0 {
		t.Fatalf("toast remains %+v", s.toasts)
	}
}

func TestBroadcastSubscriberComposeIsCommandOnly(t *testing.T) {
	self := testPublic(t)
	s := newScreen(nil)
	s.snap.ownKey = self
	s.snap.channels = []channelSnap{{
		id: "news", label: "news", mode: "broadcast", membersOK: true, roleOK: true,
		members: []string{self, testPublic(t)}, publishers: []string{testPublic(t)},
	}}
	s.sel = 1
	opened, in, _ := reduce(s, key("enter"))
	if in.line != "channel sync news" {
		t.Fatalf("sync %q", in.line)
	}
	if opened.focus != focusScroll {
		t.Fatalf("focus %d", opened.focus)
	}
	opened.focus = focusCompose
	typed, _, _ := reduce(opened, key("h"))
	if typed.compose != "" {
		t.Fatalf("typed %q", typed.compose)
	}
	typed, _, _ = reduce(typed, key(":"))
	if typed.compose != ":" {
		t.Fatalf("prefix %q", typed.compose)
	}
	typed.compose = "hello"
	typed.cursor = 5
	blocked, in, _ := reduce(typed, key("enter"))
	if in.line != "" {
		t.Fatalf("sent %q", in.line)
	}
	if blocked.compose != "hello" {
		t.Fatalf("draft %q", blocked.compose)
	}
	blocked.compose = ":channel list"
	blocked.cursor = len([]rune(blocked.compose))
	_, in, _ = reduce(blocked, key("enter"))
	if in.line != "channel list" {
		t.Fatalf("command %q", in.line)
	}
}

func TestChannelSendUsesCapturedID(t *testing.T) {
	self := testPublic(t)
	peer := testPublic(t)
	s := newScreen(nil)
	s.snap.ownKey = self
	s.snap.focused = true
	s.snap.focusedPeer = peer
	s.snap.liveIDs = map[string]ConvID{peer: "req-live"}
	s.snap.channels = []channelSnap{{
		id: "team", label: "team", mode: "group", membersOK: true, roleOK: true,
		members: []string{self},
	}}
	s.active = viewRef{kind: viewChannel, id: "team"}
	s.openChannel = "team"
	s.focus = focusCompose
	s.compose = "hello channel"
	s.cursor = len([]rune(s.compose))
	_, in, _ := reduce(s, key("enter"))
	if in.line != "channel send team hello channel" {
		t.Fatalf("line %q", in.line)
	}
}

func TestChannelViewStillBlocksKeyChange(t *testing.T) {
	self := testPublic(t)
	peer := testPublic(t)
	s := newScreen(nil)
	s.snap.ownKey = self
	s.snap.channels = []channelSnap{{
		id: "team", mode: "group", membersOK: true, roleOK: true,
		members: []string{self, peer},
	}}
	s.snap.pending = []pendingPin{{ref: "mina", oldKey: peer, newKey: testPublic(t)}}
	s.active = viewRef{kind: viewChannel, id: "team"}
	s.openChannel = "team"
	s.focus = focusCompose
	s.compose = "do not send"
	s.cursor = len([]rune(s.compose))
	next, in, cmd := reduce(s, key("enter"))
	if in.line != "" || next.compose != "do not send" || cmd == nil {
		t.Fatalf("gate %+v %q", next, in.line)
	}
}

func TestTooSmallConsumesInput(t *testing.T) {
	s := newScreen(nil)
	s.width, s.height = 39, 9
	s.focus = focusCompose
	s.compose = "secret"
	s.cursor = 6
	next, in, _ := reduce(s, key("enter"))
	if in.line != "" || next.compose != "secret" {
		t.Fatalf("sent from too small %+v %q", next, in.line)
	}
	view := next.View()
	if !strings.Contains(view, "Terminal too small: 39x9") {
		t.Fatalf("view %q", view)
	}
}

func TestChannelVerbsDispatch(t *testing.T) {
	verbs := []string{
		"channel keypackage",
		"channel create group team",
		"channel list",
		"channel info team",
		"channel invite team " + testPublic(t),
		"channel sync team",
		"channel send team hi",
		"channel read team",
		"channel remove team " + testPublic(t),
		"channel promote team " + testPublic(t),
		"channel demote team " + testPublic(t),
	}
	for _, line := range verbs {
		parsed := parseDeskLine(line)
		if !parsed.command || parsed.unknown {
			t.Fatalf("%s %+v", line, parsed)
		}
		if _, _, lobby := parseLobbyVerb(parsed.text); !lobby {
			t.Fatalf("lobby verb %s", line)
		}
	}
}

func submitCompose(s screen, text string) (screen, intent, tea.Cmd) {
	s.focus = focusCompose
	s.compose = text
	s.cursor = graphemeCount(text)
	return reduce(s, key("enter"))
}

func TestLiteralAndPlainLinesStayOnActiveView(t *testing.T) {
	self := testPublic(t)
	other := testPublic(t)
	live := deskSnapshot{
		ownKey:      self,
		focused:     true,
		focusedPeer: other,
		liveIDs:     map[string]ConvID{other: "req-other"},
		mailboxOn:   true,
	}

	sub := newScreen(nil)
	sub.snap = live
	sub.snap.channels = []channelSnap{{
		id: "news", label: "news", mode: "broadcast", membersOK: true, roleOK: true,
		members: []string{self, other}, publishers: []string{other},
	}}
	sub.active = viewRef{kind: viewChannel, id: "news"}
	sub.openChannel = "news"
	blocked, in, _ := submitCompose(sub, "::x")
	if in.line != "" {
		t.Fatalf("subscriber literal dispatched %q", in.line)
	}
	if blocked.compose != "::x" {
		t.Fatalf("subscriber draft %q", blocked.compose)
	}

	group := newScreen(nil)
	group.snap = live
	group.snap.channels = []channelSnap{{
		id: "team", label: "team", mode: "group", membersOK: true, roleOK: true,
		members: []string{self, other},
	}}
	group.active = viewRef{kind: viewChannel, id: "team"}
	group.openChannel = "team"
	_, in, _ = submitCompose(group, "::x")
	if in.line != "channel send team :x" {
		t.Fatalf("channel literal %q", in.line)
	}
	_, in, _ = submitCompose(group, "hello")
	if in.line != "channel send team hello" {
		t.Fatalf("channel plain %q", in.line)
	}

	async := newScreen(nil)
	async.snap = live
	async.active = viewRef{kind: viewAsync, id: self}
	_, in, _ = submitCompose(async, "::x")
	if in.line != "start "+self+" :x" {
		t.Fatalf("async literal %q", in.line)
	}
	_, in, _ = submitCompose(async, "hello")
	if in.line != "start "+self+" hello" {
		t.Fatalf("async plain %q", in.line)
	}

	chat := newScreen(nil)
	chat.snap = live
	chat.active = viewRef{kind: viewLive, id: other}
	chat.phase = phaseChat
	_, in, _ = submitCompose(chat, "::x")
	if in.line != ":x" {
		t.Fatalf("live literal %q", in.line)
	}

	lobby := newScreen(nil)
	lobby.snap = live
	refused, in, _ := submitCompose(lobby, "::x")
	if in.line != "" {
		t.Fatalf("lobby literal dispatched %q", in.line)
	}
	if refused.compose != "::x" || refused.hint != "unknown command" {
		t.Fatalf("lobby refuse %+v %q", refused, refused.hint)
	}
	_, in, _ = submitCompose(lobby, "hello")
	if in.line != "" {
		t.Fatalf("lobby plain dispatched %q", in.line)
	}
}

func TestDeskCommandPrefixes(t *testing.T) {
	if got := parseDeskLine("::hello"); !got.literal || got.text != ":hello" {
		t.Fatalf("literal %+v", got)
	}
	if got := parseDeskLine(":help"); !got.help {
		t.Fatalf("help %+v", got)
	}
	if got := parseDeskLine("/lobby"); !got.lobby {
		t.Fatalf("lobby %+v", got)
	}
	if got := parseDeskLine(":nope"); !got.unknown {
		t.Fatalf("unknown %+v", got)
	}
}

func TestSanitizeWideAndBidi(t *testing.T) {
	got := sanitizeDisplay("Mi\x1b[31mna\u202e")
	if strings.Contains(got, "\x1b") || strings.Contains(got, "\u202e") {
		t.Fatalf("unsanitized %q", got)
	}
	wrapped := wrapText("日本語", 4)
	if len(wrapped) < 2 {
		t.Fatalf("cjk wrap %q", wrapped)
	}
	for _, line := range wrapped {
		if displayWidth(line) > 4 {
			t.Fatalf("width %q", line)
		}
	}
}
