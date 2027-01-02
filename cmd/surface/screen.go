package main

import (
	"errors"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type phase uint8

const (
	phaseLobby phase = iota
	phaseConnecting
	phaseChat
)

type focus uint8

const (
	focusPeers focus = iota
	focusScroll
	focusCompose
)

type noteKind uint8

const (
	noteText noteKind = iota
	notePeer
	noteSelf
	noteLookup
	noteInvite
	notePhase
	noteClear
	noteToast
)

type toastLevel uint8

const (
	toastInfo toastLevel = iota
	toastSuccess
	toastWarn
	toastError
)

type note struct {
	kind    noteKind
	phase   phase
	text    string
	key     string
	id      string
	state   string
	address string
	level   toastLevel
}

type row struct {
	key     string
	state   string
	address string
	invite  string
}

type intent struct {
	line string
	quit bool
}

type lineDone struct{ err error }

type toast struct {
	id    uint64
	level toastLevel
	text  string
}

type toastExpired struct{ id uint64 }

const (
	toastTTL    = 3 * time.Second
	maxToasts   = 3
	toastMaxW   = 36
	chromeLines = 2
)

type screen struct {
	app         *app
	phase       phase
	focus       focus
	rows        []row
	sel         int
	lines       []string
	follow      bool
	top         int
	compose     string
	cursor      int
	width       int
	height      int
	myKey       string
	hint        string
	toasts      []toast
	toastSeq    uint64
	limitText   string
	limitLevel  toastLevel
	snap        deskSnapshot
	ascii       bool
	noColor     bool
	openChannel string
}

func newScreen(a *app) screen {
	key := ""
	if a != nil {
		key = a.myKey
	}
	s := screen{
		app:     a,
		follow:  true,
		width:   80,
		height:  24,
		myKey:   key,
		ascii:   detectASCII(),
		noColor: detectNoColor(),
		lines: []string{
			"commands: lookup <key> | connect <key> | accept <id> | reject <id> | fingerprint [key] | safety <key> | verify <key> | unverify <key> | start <key> <text> | label <name> <key> | trust <name> | channel ... | quit",
			"(in chat: type messages; /chats /focus /quit; lobby verbs still work)",
		},
	}
	return s.refreshSnapshot()
}

func (s screen) Init() tea.Cmd {
	if s.app == nil {
		return nil
	}
	app := s.app
	return func() tea.Msg {
		return snapshotMsg(app.captureDeskSnapshot())
	}
}

func (s screen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	next, in, cmd := reduce(s, msg)
	if in.quit {
		if next.app != nil {
			next.app.cancel()
		}
		return next, tea.Quit
	}
	var action tea.Cmd
	if next.app != nil && in.line != "" {
		app := next.app
		line := in.line
		action = func() tea.Msg {
			err := app.handleLine(line)
			return lineDone{err: err}
		}
	}
	next = next.refreshSnapshot()
	return next, tea.Batch(cmd, action)
}

func (s screen) View() string {
	width, height, leftW, rightW, body := s.geom()
	left := s.peerLines(leftW, body)
	right := s.chatLines(rightW, body)
	headerN := s.rightHeaderLines()
	rows := make([]string, 0, height)
	sepGlyph := "│"
	if s.ascii {
		sepGlyph = "|"
	}
	for i := 0; i < body; i++ {
		l := s.stylePeerCell(left[i], leftW, i == 0)
		r := fit(right[i].text, rightW)
		if !s.noColor {
			r = styleChatCell(right[i], rightW, i < headerN, s.focus == focusScroll)
		}
		sep := sepGlyph
		if !s.noColor {
			sep = styleSep.Render(sepGlyph)
		}
		rows = append(rows, l+sep+r)
	}
	warn := s.limitText
	warnStyle := lipgloss.NewStyle().Foreground(colorWarn)
	if s.limitLevel == toastError {
		warnStyle = lipgloss.NewStyle().Foreground(colorErr)
	}
	statusLine := fit(s.statusText(), width)
	composeLine := fit(s.composeText(), width)
	status := statusLine
	compose := composeLine
	if !s.noColor {
		status = styleStatus.Width(width).Render(statusLine)
		compose = styleCompose(s.focus == focusCompose).Width(width).Render(composeLine)
	}
	if warn != "" {
		if s.noColor {
			status += " " + warn
		} else {
			status += warnStyle.Render(" " + warn)
		}
	}
	rows = append(rows, status)
	rows = append(rows, compose)
	rows = s.overlayToasts(rows, width)
	return strings.Join(rows, "\n")
}

func reduce(s screen, msg tea.Msg) (screen, intent, tea.Cmd) {
	if _, ok := msg.(snapshotMsg); !ok {
		s = s.refreshSnapshot()
	}
	switch m := msg.(type) {
	case snapshotMsg:
		return s.applySnapshot(deskSnapshot(m)), intent{}, nil
	case tea.WindowSizeMsg:
		s.width = m.Width
		s.height = m.Height
		s = s.stick()
		return s, intent{}, nil
	case note:
		return applyNote(s, m)
	case toastExpired:
		return s.dropToast(m.id), intent{}, nil
	case lineDone:
		if errors.Is(m.err, errStop) {
			return s, intent{quit: true}, nil
		}
		return s, intent{}, nil
	case tea.MouseMsg:
		return reduceMouse(s, m)
	case tea.KeyMsg:
		return reduceKey(s, m)
	default:
		return s, intent{}, nil
	}
}

func applyNote(s screen, n note) (screen, intent, tea.Cmd) {
	switch n.kind {
	case noteText:
		text := strings.Trim(n.text, "\n")
		if text != "" {
			s = s.addLine(text)
		}
	case notePeer:
		s = s.addLine("peer: " + n.text)
	case noteSelf:
		s = s.addLine("you: " + n.text)
	case noteLookup:
		s = s.touch(n.key, n.state, n.address, "")
		if n.text != "" {
			s = s.addLine(n.text)
		}
	case noteInvite:
		s = s.touch(n.key, "", "", n.id)
		text := inviteText(s.displayPeer(n.key), n.id)
		var cmd tea.Cmd
		s, cmd = s.pushToast(toastInfo, text)
		return s, intent{}, cmd
	case notePhase:
		s.phase = n.phase
		s.hint = ""
		if s.phase == phaseChat {
			s.focus = focusCompose
		}
		if s.phase == phaseLobby && s.compose == "" {
			s.focus = focusPeers
		}
	case noteClear:
		rows := append([]row(nil), s.rows...)
		for i := range rows {
			if rows[i].invite == n.id {
				rows[i].invite = ""
			}
		}
		s.rows = rows
	case noteToast:
		text := strings.Trim(n.text, "\n")
		if text == "" {
			return s, intent{}, nil
		}
		var cmd tea.Cmd
		s, cmd = s.pushToast(n.level, text)
		return s, intent{}, cmd
	}
	return s, intent{}, nil
}

func (s screen) pushToast(level toastLevel, text string) (screen, tea.Cmd) {
	text = strings.TrimSpace(text)
	if text == "" {
		return s, nil
	}
	for i := range s.toasts {
		if s.toasts[i].text == text {
			id := s.toasts[i].id
			s.toasts[i].level = level
			return s, toastTick(id)
		}
	}
	s.toastSeq++
	id := s.toastSeq
	next := append(append([]toast(nil), s.toasts...), toast{id: id, level: level, text: text})
	if len(next) > maxToasts {
		next = append([]toast(nil), next[len(next)-maxToasts:]...)
	}
	s.toasts = next
	return s, toastTick(id)
}

func toastTick(id uint64) tea.Cmd {
	return tea.Tick(toastTTL, func(time.Time) tea.Msg {
		return toastExpired{id: id}
	})
}

func (s screen) dropToast(id uint64) screen {
	out := make([]toast, 0, len(s.toasts))
	for _, t := range s.toasts {
		if t.id != id {
			out = append(out, t)
		}
	}
	s.toasts = out
	return s
}

func (s screen) dismissTopToast() screen {
	if len(s.toasts) == 0 {
		return s
	}
	return s.dropToast(s.toasts[0].id)
}

func reduceKey(s screen, k tea.KeyMsg) (screen, intent, tea.Cmd) {
	switch k.String() {
	case "ctrl+c":
		return s, intent{quit: true}, nil
	case "esc":
		if s.focus == focusCompose || s.focus == focusScroll {
			s.focus = focusPeers
			s.hint = ""
			return s, intent{}, nil
		}
		if len(s.toasts) > 0 {
			return s.dismissTopToast(), intent{}, nil
		}
		return s, intent{}, nil
	case "ctrl+u":
		if s.focus == focusCompose {
			s.compose = ""
			s.cursor = 0
		}
		return s, intent{}, nil
	case "tab":
		s.focus = (s.focus + 1) % 3
		s.hint = ""
		return s, intent{}, nil
	case "shift+tab":
		s.focus = (s.focus + 2) % 3
		s.hint = ""
		return s, intent{}, nil
	}
	switch s.focus {
	case focusScroll:
		next, in := reduceScroll(s, k)
		return next, in, nil
	case focusCompose:
		next, in, cmd := reduceCompose(s, k)
		return next, in, cmd
	default:
		next, in := reducePeers(s, k)
		return next, in, nil
	}
}

func reduceMouse(s screen, m tea.MouseMsg) (screen, intent, tea.Cmd) {
	width, _, leftW, _, body := s.geom()
	if m.Button == tea.MouseButtonWheelUp || m.Button == tea.MouseButtonWheelDown {
		overChat := m.X > leftW
		overPeers := m.X <= leftW
		if overChat || s.focus == focusScroll {
			s.focus = focusScroll
			s.follow = false
			if m.Button == tea.MouseButtonWheelUp && s.top > 0 {
				s.top--
			}
			if m.Button == tea.MouseButtonWheelDown && s.top+1 < s.chatLen() {
				s.top++
			}
			return s, intent{}, nil
		}
		if overPeers {
			s.focus = focusPeers
			if m.Button == tea.MouseButtonWheelUp && s.sel > 0 {
				s.sel--
			}
			if m.Button == tea.MouseButtonWheelDown && s.sel+1 < s.listLen() {
				s.sel++
			}
		}
		return s, intent{}, nil
	}
	if m.Action != tea.MouseActionPress || m.Button != tea.MouseButtonLeft {
		return s, intent{}, nil
	}
	if hit, ok := s.toastHit(m.X, m.Y, width); ok {
		return s.dropToast(hit), intent{}, nil
	}
	if m.Y == body {
		return s, intent{}, nil
	}
	switch {
	case m.Y >= body+1:
		s.focus = focusCompose
		s.hint = ""
	case m.X <= leftW:
		s.focus = focusPeers
		s.hint = ""
		row := m.Y - 1
		if row >= 0 && row < s.listLen() {
			s.sel = row
		}
	default:
		s.focus = focusScroll
		s.hint = ""
	}
	return s, intent{}, nil
}

func (s screen) toastHit(x, y, width int) (uint64, bool) {
	if y < 0 || y >= len(s.toasts) {
		return 0, false
	}
	t := s.toasts[y]
	label := toastLabel(t)
	if !s.noColor {
		label = toastStyle(t.level).MaxWidth(toastMaxW).Render(label)
	}
	tw := lipgloss.Width(label)
	if tw > width {
		tw = width
	}
	start := width - tw
	if start < 0 {
		start = 0
	}
	if x < start {
		return 0, false
	}
	return t.id, true
}

func reducePeers(s screen, k tea.KeyMsg) (screen, intent) {
	switch k.String() {
	case "j", "down":
		if s.sel+1 < s.listLen() {
			s.sel++
		}
	case "k", "up":
		if s.sel > 0 {
			s.sel--
		}
	case "enter":
		if ch, ok := s.selectedChannel(); ok {
			s.openChannel = ch.id
			s.focus = focusScroll
			return s, intent{line: "channel read " + ch.id}
		}
		row, ok := s.selected()
		if !ok || row.key == "" {
			break
		}
		s.openChannel = ""
		if id := s.liveIDFor(row.key); id != "" {
			return s, intent{line: "/focus " + string(id)}
		}
		s.phase = phaseConnecting
		s.hint = "connecting"
		return s, intent{line: "connect " + row.key}
	case "a":
		row, ok := s.selected()
		if ok && row.invite != "" {
			return s, intent{line: "accept " + row.invite}
		}
	case "r":
		row, ok := s.selected()
		if ok && row.invite != "" {
			return s, intent{line: "reject " + row.invite}
		}
	case "q":
		if s.phase == phaseChat {
			s.hint = "type /quit to leave chat"
			return s, intent{}
		}
		return s, intent{line: "quit"}
	case "l":
		s.focus = focusCompose
	case "g":
		s.top = 0
		s.follow = false
	case "G":
		s.follow = true
		s = s.stick()
	}
	return s, intent{}
}

func reduceScroll(s screen, k tea.KeyMsg) (screen, intent) {
	page := s.chatViewHeight()
	switch k.String() {
	case "j", "down":
		s.follow = false
		if s.top+1 < s.chatLen() {
			s.top++
		}
	case "k", "up":
		s.follow = false
		if s.top > 0 {
			s.top--
		}
	case "pgdown":
		s.follow = false
		s.top += page
		s = s.clampTop()
	case "pgup":
		s.follow = false
		s.top -= page
		if s.top < 0 {
			s.top = 0
		}
	case "g":
		s.top = 0
		s.follow = false
	case "G":
		s.follow = true
		s = s.stick()
	}
	return s, intent{}
}

func reduceCompose(s screen, k tea.KeyMsg) (screen, intent, tea.Cmd) {
	switch k.String() {
	case "enter":
		line := strings.TrimSpace(s.compose)
		if line == "" {
			s.compose = ""
			s.cursor = 0
			return s, intent{}, nil
		}
		if s.composeSendBlocked(line) {
			next, cmd := s.pushToast(toastError, sendBlockedToast(blockedNamesFromScreen(s), s.ascii))
			return next, intent{}, cmd
		}
		s.compose = ""
		s.cursor = 0
		if s.openChannel != "" && !composeIsCommand(line) {
			return s, intent{line: "channel send " + s.openChannel + " " + line}, nil
		}
		if s.phase != phaseChat && strings.HasPrefix(line, "connect ") {
			s.phase = phaseConnecting
			s.hint = "connecting"
		}
		return s, intent{line: line}, nil
	case "backspace":
		s = s.deleteBack()
	case "left":
		if s.cursor > 0 {
			s.cursor--
		}
	case "right":
		if s.cursor < len([]rune(s.compose)) {
			s.cursor++
		}
	case " ":
		s = s.insert(" ")
	default:
		if k.Type == tea.KeyRunes {
			text := string(k.Runes)
			if k.Paste {
				text = sanitizePaste(text)
			}
			if text != "" {
				s = s.insert(text)
			}
		}
	}
	return s, intent{}, nil
}

func (s screen) selected() (row, bool) {
	if s.sel < 0 || s.sel >= len(s.rows) {
		return row{}, false
	}
	return s.rows[s.sel], true
}

func (s screen) selectedChannel() (channelSnap, bool) {
	idx := s.sel - len(s.rows)
	if idx < 0 || idx >= len(s.snap.channels) {
		return channelSnap{}, false
	}
	return s.snap.channels[idx], true
}

func (s screen) touch(key, state, address, invite string) screen {
	if key == "" {
		return s
	}
	rows := append([]row(nil), s.rows...)
	for i := range rows {
		if rows[i].key != key {
			continue
		}
		if state != "" {
			rows[i].state = state
		}
		if address != "" {
			rows[i].address = address
		}
		if invite != "" {
			rows[i].invite = invite
		}
		s.rows = rows
		s.sel = i
		return s
	}
	if state == "" {
		state = "request"
	}
	s.rows = append(rows, row{key: key, state: state, address: address, invite: invite})
	s.sel = len(s.rows) - 1
	return s
}

func (s screen) addLine(text string) screen {
	s.lines = append(append([]string(nil), s.lines...), text)
	return s.stick()
}

func (s screen) stick() screen {
	if !s.follow {
		return s.clampTop()
	}
	visible := s.chatViewHeight()
	s.top = s.chatLen() - visible
	if s.top < 0 {
		s.top = 0
	}
	return s
}

func (s screen) clampTop() screen {
	maxTop := s.chatLen() - 1
	if maxTop < 0 {
		maxTop = 0
	}
	if s.top > maxTop {
		s.top = maxTop
	}
	if s.top < 0 {
		s.top = 0
	}
	return s
}

func (s screen) geom() (width, height, leftW, rightW, body int) {
	width = s.width
	height = s.height
	if width < 20 {
		width = 20
	}
	if height < 6 {
		height = 6
	}
	leftW = 22
	if width < 70 {
		leftW = 16
	}
	rightW = width - leftW - 1
	if rightW < 8 {
		rightW = 8
		leftW = width - rightW - 1
		if leftW < 8 {
			leftW = 8
		}
	}
	body = height - chromeLines
	if body < 1 {
		body = 1
	}
	return width, height, leftW, rightW, body
}

func (s screen) bodyHeight() int {
	_, _, _, _, body := s.geom()
	return body
}

func (s screen) rightHeaderLines() int {
	if s.conversationOpen() {
		return 2
	}
	return 1
}

func (s screen) conversationOpen() bool {
	return s.openChannel != "" || s.snap.focused
}

func (s screen) pinnedWarnLines(width int) []string {
	narrow := width < 44 || s.height < 24
	if pending := s.activePending(); len(pending) > 0 {
		return keyChangeWarningLines(pending, s.snap, width, narrow, s.ascii)
	}
	if s.snap.identityMismatch {
		return identityMismatchLines(narrow, width)
	}
	if s.conversationOpen() && s.openChannel == "" && cryptoForPeer(s.snap, s.snap.focusedPeer) == cryptoClassic {
		return []string{fallbackWarnLine(narrow, s.ascii, width)}
	}
	return nil
}

func (s screen) chatViewHeight() int {
	_, _, _, rightW, _ := s.geom()
	visible := s.bodyHeight() - s.rightHeaderLines() - len(s.pinnedWarnLines(rightW))
	if visible < 1 {
		return 1
	}
	return visible
}

func (s screen) chatSourceLines() []string {
	if s.openChannel != "" {
		return s.lines
	}
	if s.snap.focused {
		return s.snap.focusedLines
	}
	return s.lines
}

func (s screen) wrappedChat(width int) []chatCell {
	return wrapChatLines(s.chatSourceLines(), width)
}

func (s screen) chatLen() int {
	_, _, _, rightW, _ := s.geom()
	return len(s.wrappedChat(rightW))
}

func (s screen) insert(text string) screen {
	runes := []rune(s.compose)
	if s.cursor > len(runes) {
		s.cursor = len(runes)
	}
	head := string(runes[:s.cursor])
	tail := string(runes[s.cursor:])
	s.compose = head + text + tail
	s.cursor += len([]rune(text))
	return s
}

func (s screen) deleteBack() screen {
	runes := []rune(s.compose)
	if s.cursor == 0 || len(runes) == 0 {
		return s
	}
	if s.cursor > len(runes) {
		s.cursor = len(runes)
	}
	s.compose = string(runes[:s.cursor-1]) + string(runes[s.cursor:])
	s.cursor--
	return s
}

func (s screen) peerLines(width, n int) []string {
	out := make([]string, n)
	out[0] = fit("peers", width)
	cursor := "▸ "
	if s.ascii {
		cursor = "> "
	}
	for i := 1; i < n; i++ {
		idx := i - 1
		if idx >= s.listLen() {
			out[i] = ""
			continue
		}
		mark := "  "
		if idx == s.sel && s.focus == focusPeers {
			mark = cursor
		}
		if idx < len(s.rows) {
			row := s.rows[idx]
			name := sanitizeDisplay(s.displayPeer(row.key))
			if s.ascii {
				name = strings.ReplaceAll(name, "…", "...")
			}
			code := cryptoCode(cryptoForPeer(s.snap, row.key))
			glyph := verifyGlyph(verifyForPeer(s.snap, row.key), s.ascii)
			out[i] = formatBadgeRow(mark, name, code, glyph, width, s.ascii)
			continue
		}
		ch := s.snap.channels[idx-len(s.rows)]
		name := ch.label
		if name == "" {
			name = ch.id
		}
		kind, _, _ := verifyForMembers(s.snap, ch.members, ch.membersOK)
		out[i] = formatBadgeRow(mark, sanitizeDisplay(name), cryptoCode(cryptoMLS), verifyGlyph(kind, s.ascii), width, s.ascii)
	}
	return out
}

func (s screen) chatLines(width, n int) []chatCell {
	out := make([]chatCell, n)
	header := s.rightHeaderLines()
	warns := s.pinnedWarnLines(width)
	if s.openChannel != "" {
		ch, _ := s.channelByID(s.openChannel)
		name := ch.label
		if name == "" {
			name = ch.id
		}
		kind, verified, total := verifyForMembers(s.snap, ch.members, ch.membersOK)
		verify := verifyHeader(kind, verified, total, true, s.ascii)
		narrow := width < 44
		out[0] = chatCell{text: conversationTitle(name, "", false, narrow, s.ascii, width, verify)}
		if header > 1 && n > 1 {
			crypto := cryptoHeader(cryptoMLS, narrow, s.ascii, false)
			out[1] = chatCell{text: padDisplay(" "+crypto, width)}
		}
	} else if s.conversationOpen() {
		peer := s.snap.focusedPeer
		name := sanitizeDisplay(s.displayPeer(peer))
		if s.ascii {
			name = strings.ReplaceAll(name, "…", "...")
		}
		labeled := snapshotLabel(s.snap.labels, peer, s.myKey) != ""
		kind := verifyForPeer(s.snap, peer)
		verify := verifyHeader(kind, 0, 0, false, s.ascii)
		narrow := width < 44
		out[0] = chatCell{text: conversationTitle(name, peer, labeled, narrow, s.ascii, width, verify)}
		if header > 1 && n > 1 {
			crypto := cryptoHeader(cryptoForPeer(s.snap, peer), narrow, s.ascii, s.snap.liveResume[peer])
			out[1] = chatCell{text: padDisplay(" "+crypto, width)}
		}
	} else {
		title := "chat"
		if s.myKey != "" {
			title = s.myKey
		}
		out[0] = chatCell{text: title}
	}
	for i, line := range warns {
		idx := header + i
		if idx < n {
			out[idx] = chatCell{text: line, role: "warn"}
		}
	}
	cells := s.wrappedChat(width)
	start := s.top
	visible := n - header - len(warns)
	if visible < 1 {
		visible = 1
	}
	if (s.snap.focused || s.openChannel != "") && s.follow {
		start = len(cells) - visible
		if start < 0 {
			start = 0
		}
	}
	base := header + len(warns)
	for i := base; i < n; i++ {
		idx := start + i - base
		if idx >= 0 && idx < len(cells) {
			out[i] = cells[idx]
		}
	}
	return out
}

func (s screen) liveIDFor(peer string) ConvID {
	if peer == "" || s.snap.liveIDs == nil {
		return ""
	}
	return s.snap.liveIDs[peer]
}

func (s screen) statusText() string {
	if s.hint != "" {
		return s.hint
	}
	extra := strings.Join(s.snap.statusLines, " | ")
	var base string
	switch s.phase {
	case phaseChat:
		base = "chat  tab panes  enter send  wheel scroll  click focus  /focus /chats  /quit leave"
	case phaseConnecting:
		base = "connecting"
	default:
		base = "lobby  j/k move  enter connect  a/r invite  wheel/click  l type  q quit"
	}
	status := base
	if extra != "" {
		status += "  " + extra
	}
	if n := pendingCount(s.snap.pending); n > 0 && len(s.activePending()) == 0 {
		status += "  " + keyChangeStatus(n)
	} else if len(s.activePending()) > 0 {
		status += "  ! key changed"
	}
	return status
}

func (s screen) composeText() string {
	prompt := "› "
	cursor := "█"
	if s.ascii {
		prompt = "> "
		cursor = "_"
	}
	runes := []rune(s.compose)
	if s.cursor > len(runes) {
		s.cursor = len(runes)
	}
	if s.focus == focusCompose {
		return prompt + string(runes[:s.cursor]) + cursor + string(runes[s.cursor:])
	}
	return prompt + string(runes)
}

func (s screen) overlayToasts(rows []string, width int) []string {
	if len(s.toasts) == 0 || width < 8 {
		return rows
	}
	limit := len(s.toasts)
	if limit > len(rows) {
		limit = len(rows)
	}
	for i := 0; i < limit; i++ {
		label := toastLabel(s.toasts[i])
		maxW := toastMaxW
		if strings.Contains(s.toasts[i].text, "key changed") {
			maxW = width
		}
		if !s.noColor {
			label = toastStyle(s.toasts[i].level).MaxWidth(maxW).Render(label)
		}
		rows[i] = overlayRight(rows[i], label, width)
	}
	return rows
}

func toastLabel(t toast) string {
	prefix := "info"
	switch t.level {
	case toastSuccess:
		prefix = "ok"
	case toastWarn:
		prefix = "warn"
	case toastError:
		prefix = "err"
	}
	return " " + prefix + " · " + t.text + " "
}

func overlayRight(base, overlay string, width int) string {
	ow := lipgloss.Width(overlay)
	if ow >= width {
		return lipgloss.NewStyle().MaxWidth(width).Render(overlay)
	}
	keep := width - ow
	if keep < 0 {
		keep = 0
	}
	trimmed := truncateCells(base, keep)
	pad := keep - lipgloss.Width(trimmed)
	if pad < 0 {
		pad = 0
	}
	return trimmed + strings.Repeat(" ", pad) + overlay
}

func truncateCells(text string, width int) string {
	if width <= 0 {
		return ""
	}
	if lipgloss.Width(text) <= width {
		return text
	}
	runes := []rune(lipgloss.NewStyle().MaxWidth(width).Render(text))
	return string(runes)
}

func fit(text string, width int) string {
	if width <= 0 {
		return ""
	}
	runes := []rune(text)
	if len(runes) > width {
		return string(runes[:width])
	}
	return text + strings.Repeat(" ", width-len(runes))
}

var (
	colorMuted  = lipgloss.AdaptiveColor{Light: "#5A6570", Dark: "#8B949E"}
	colorAccent = lipgloss.AdaptiveColor{Light: "#0F6B4C", Dark: "#3DDC97"}
	colorFocus  = lipgloss.AdaptiveColor{Light: "#1A1F24", Dark: "#E6EDF3"}
	colorPanel  = lipgloss.AdaptiveColor{Light: "#F3F5F7", Dark: "#161B22"}
	colorInfo   = lipgloss.AdaptiveColor{Light: "#0B4F6C", Dark: "#7EC8E3"}
	colorOk     = lipgloss.AdaptiveColor{Light: "#0F6B4C", Dark: "#3DDC97"}
	colorWarn   = lipgloss.AdaptiveColor{Light: "#8A5A00", Dark: "#E3B341"}
	colorErr    = lipgloss.AdaptiveColor{Light: "#9B1D20", Dark: "#F85149"}

	styleSep    = lipgloss.NewStyle().Foreground(colorMuted)
	styleStatus = lipgloss.NewStyle().
			Foreground(colorMuted).
			Background(colorPanel)
	styleTitle = lipgloss.NewStyle().
			Foreground(colorAccent).
			Bold(true)
	styleTitleFocus = lipgloss.NewStyle().
			Foreground(colorFocus).
			Background(colorAccent).
			Bold(true)
	styleComposeIdle = lipgloss.NewStyle().
				Foreground(colorMuted)
	styleComposeFocus = lipgloss.NewStyle().
				Foreground(colorFocus).
				Bold(true)
)

func (s screen) stylePeerCell(text string, width int, title bool) string {
	fitted := fit(text, width)
	if s.noColor {
		return fitted
	}
	if title {
		st := styleTitle
		if s.focus == focusPeers {
			st = styleTitleFocus
		}
		return st.Width(width).Render(fitted)
	}
	if strings.Contains(text, " !") || strings.Contains(text, "[!]") {
		return lipgloss.NewStyle().Foreground(colorErr).Bold(true).Width(width).Render(fitted)
	}
	if strings.HasPrefix(text, "▸ ") || strings.HasPrefix(text, "> ") {
		return lipgloss.NewStyle().Foreground(colorAccent).Width(width).Render(fitted)
	}
	return lipgloss.NewStyle().Width(width).Render(fitted)
}

func styleChatCell(cell chatCell, width int, title, focused bool) string {
	fitted := fit(cell.text, width)
	if title {
		st := styleTitle
		if focused {
			st = styleTitleFocus
		}
		return st.Width(width).Render(fitted)
	}
	switch {
	case cell.role == "warn":
		return lipgloss.NewStyle().Foreground(colorErr).Bold(true).Width(width).Render(fitted)
	case strings.HasPrefix(cell.text, "▸ "):
		return lipgloss.NewStyle().Foreground(colorAccent).Width(width).Render(fitted)
	case cell.role == "you":
		return lipgloss.NewStyle().Foreground(colorAccent).Width(width).Render(fitted)
	case cell.role == "peer":
		return lipgloss.NewStyle().Foreground(colorInfo).Width(width).Render(fitted)
	default:
		return lipgloss.NewStyle().Width(width).Render(fitted)
	}
}

func styleCompose(focused bool) lipgloss.Style {
	if focused {
		return styleComposeFocus
	}
	return styleComposeIdle
}

func toastStyle(level toastLevel) lipgloss.Style {
	fg := colorInfo
	switch level {
	case toastSuccess:
		fg = colorOk
	case toastWarn:
		fg = colorWarn
	case toastError:
		fg = colorErr
	}
	return lipgloss.NewStyle().
		Foreground(lipgloss.AdaptiveColor{Light: "#F7FAFC", Dark: "#0D1117"}).
		Background(fg).
		Bold(true)
}
