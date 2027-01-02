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
	noteLobby
	noteChannel
	noteDetails
	noteHelp
	noteAsync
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
	line    string
	quit    bool
	suspend bool
}

type viewKind uint8

const (
	viewLobby viewKind = iota
	viewLive
	viewAsync
	viewChannel
)

type viewRef struct {
	kind viewKind
	id   string
}

type draft struct {
	text   string
	cursor int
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
	app           *app
	phase         phase
	focus         focus
	rows          []row
	sel           int
	lines         []string
	follow        bool
	top           int
	compose       string
	cursor        int
	width         int
	height        int
	myKey         string
	hint          string
	toasts        []toast
	toastSeq      uint64
	limitText     string
	limitLevel    toastLevel
	snap          deskSnapshot
	ascii         bool
	noColor       bool
	openChannel   string
	active        viewRef
	modal         modalKind
	modalReturn   focus
	modalTop      int
	modalTarget   string
	drafts        map[string]draft
	blockedDrafts map[string]string
	leftTop       int
	channelUnread map[string]int
	asyncLines    map[string][]string
	syncing       string
	loading       bool
}

func newScreen(a *app) screen {
	key := ""
	if a != nil {
		key = a.myKey
	}
	s := screen{
		app:           a,
		follow:        true,
		width:         80,
		height:        24,
		myKey:         key,
		ascii:         detectASCII(),
		noColor:       detectNoColor(),
		drafts:        map[string]draft{},
		blockedDrafts: map[string]string{},
		channelUnread: map[string]int{},
		asyncLines:    map[string][]string{},
		loading:       a != nil,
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
	if in.suspend {
		return next, tea.Suspend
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
	g := s.layout()
	if g.kind == layoutTooSmall {
		return strings.Join(tooSmallLines(s.width, s.height), "\n")
	}
	width, height, leftW, rightW, body := g.width, g.height, g.leftW, g.rightW, g.body
	rows := make([]string, 0, height)
	if g.kind == layoutSingle {
		if s.focus == focusPeers && s.modal == modalNone {
			left := s.peerLines(width, body)
			for i := 0; i < body; i++ {
				rows = append(rows, s.stylePeerCell(left[i], width, i == 0 && s.leftTop == 0))
			}
		} else {
			right := s.chatLines(width, body)
			headerN := s.rightHeaderLines()
			for i := 0; i < body; i++ {
				r := padDisplay(right[i].text, width)
				if !s.noColor {
					r = styleChatCell(right[i], width, i < headerN, s.focus == focusScroll)
				}
				rows = append(rows, r)
			}
		}
	} else {
		left := s.peerLines(leftW, body)
		right := s.chatLines(rightW, body)
		headerN := s.rightHeaderLines()
		sepGlyph := "│"
		if s.ascii {
			sepGlyph = "|"
		}
		for i := 0; i < body; i++ {
			l := s.stylePeerCell(left[i], leftW, i == 0 && s.leftTop == 0)
			r := padDisplay(right[i].text, rightW)
			if !s.noColor {
				r = styleChatCell(right[i], rightW, i < headerN, s.focus == focusScroll)
			}
			sep := sepGlyph
			if !s.noColor {
				sep = styleSep.Render(sepGlyph)
			}
			rows = append(rows, l+sep+r)
		}
	}
	statusLine := padDisplay(truncateDisplay(s.statusText(), width, ellipsisGlyph(s.ascii)), width)
	composeLine := padDisplay(s.composeText(), width)
	status := statusLine
	compose := composeLine
	if !s.noColor {
		status = styleStatus.Width(width).Render(statusLine)
		compose = styleCompose(s.focus == focusCompose && s.modal == modalNone).Width(width).Render(composeLine)
	}
	rows = append(rows, status)
	rows = append(rows, compose)
	if s.modal == modalNone {
		rows = s.overlayToasts(rows, width, body)
	}
	rows = s.drawOverlay(rows, width)
	for i := range rows {
		rows[i] = padDisplay(rows[i], width)
	}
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
	case tea.ResumeMsg:
		s.loading = s.app != nil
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
	case noteText, noteLobby:
		text := strings.Trim(n.text, "\n")
		if text != "" {
			s = s.addLine(text)
		}
	case noteChannel:
		if n.id != "" && s.showingChannel() != n.id {
			if s.channelUnread == nil {
				s.channelUnread = map[string]int{}
			}
			s.channelUnread[n.id]++
		}
		s.syncing = ""
	case noteDetails:
		s = s.openModal(modalDetails, n.id)
	case noteHelp:
		s = s.openModal(modalHelp, s.activeDetailsID())
	case noteAsync:
		if s.asyncLines == nil {
			s.asyncLines = map[string][]string{}
		}
		s.asyncLines[n.key] = append(append([]string(nil), s.asyncLines[n.key]...), n.text)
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
			if s.snap.focusedPeer != "" {
				s.active = viewRef{kind: viewLive, id: s.snap.focusedPeer}
			}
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
	case "ctrl+z":
		return s, intent{suspend: true}, nil
	}
	if s.tooSmall() {
		if k.String() == "q" && s.focus != focusCompose {
			return s, intent{quit: true}, nil
		}
		return s, intent{}, nil
	}
	if s.modal != modalNone {
		return reduceModal(s, k)
	}
	switch k.String() {
	case "f1":
		return s.openModal(modalHelp, s.activeDetailsID()), intent{}, nil
	case "f2":
		return s.openModal(modalDetails, s.activeDetailsID()), intent{}, nil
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

func (s screen) openModal(kind modalKind, target string) screen {
	s.modalReturn = s.focus
	s.modal = kind
	s.modalTop = 0
	s.modalTarget = target
	s.hint = ""
	return s
}

func (s screen) closeModal() screen {
	s.modal = modalNone
	s.focus = s.modalReturn
	s.modalTop = 0
	s.modalTarget = ""
	return s
}

func reduceModal(s screen, k tea.KeyMsg) (screen, intent, tea.Cmd) {
	content := s.modalLines()
	visible := s.overlayBox().contentH
	maxTop := len(content) - visible
	if maxTop < 0 {
		maxTop = 0
	}
	switch k.String() {
	case "esc", "q":
		return s.closeModal(), intent{}, nil
	case "?", "f1":
		if s.modal == modalHelp {
			return s.closeModal(), intent{}, nil
		}
		s.modal = modalHelp
		s.modalTop = 0
		return s, intent{}, nil
	case "f2":
		if s.modal == modalDetails {
			return s.closeModal(), intent{}, nil
		}
		s.modal = modalDetails
		s.modalTop = 0
		s.modalTarget = s.activeDetailsID()
		return s, intent{}, nil
	case "j", "down":
		if s.modalTop < maxTop {
			s.modalTop++
		}
	case "k", "up":
		if s.modalTop > 0 {
			s.modalTop--
		}
	case "pgdown":
		s.modalTop += visible - 1
		if s.modalTop > maxTop {
			s.modalTop = maxTop
		}
	case "pgup":
		s.modalTop -= visible - 1
		if s.modalTop < 0 {
			s.modalTop = 0
		}
	case "g", "home":
		s.modalTop = 0
	case "G", "end":
		s.modalTop = maxTop
	}
	return s, intent{}, nil
}

func reduceMouse(s screen, m tea.MouseMsg) (screen, intent, tea.Cmd) {
	if s.tooSmall() {
		return s, intent{}, nil
	}
	width, _, leftW, _, body := s.geom()
	g := s.layout()
	if s.modal != modalNone {
		box := s.overlayBox()
		inside := m.X >= box.x && m.X < box.x+box.w && m.Y >= box.y && m.Y < box.y+box.h
		if m.Button == tea.MouseButtonWheelUp || m.Button == tea.MouseButtonWheelDown {
			if m.Button == tea.MouseButtonWheelUp && s.modalTop > 0 {
				s.modalTop--
			}
			if m.Button == tea.MouseButtonWheelDown {
				s.modalTop++
			}
			return s, intent{}, nil
		}
		if m.Action == tea.MouseActionPress && m.Button == tea.MouseButtonLeft {
			if inside && m.Y == box.y && m.X >= box.x+box.w-5 {
				return s.closeModal(), intent{}, nil
			}
			if !inside {
				return s.closeModal(), intent{}, nil
			}
		}
		return s, intent{}, nil
	}
	if m.Button == tea.MouseButtonWheelUp || m.Button == tea.MouseButtonWheelDown {
		overLeft := g.kind == layoutSingle && s.focus == focusPeers || g.kind == layoutSplit && m.X <= leftW
		if overLeft {
			if m.Button == tea.MouseButtonWheelUp && s.leftTop > 0 {
				s.leftTop -= 3
				if s.leftTop < 0 {
					s.leftTop = 0
				}
			}
			if m.Button == tea.MouseButtonWheelDown {
				s.leftTop += 3
			}
			return s, intent{}, nil
		}
		s.follow = false
		if m.Button == tea.MouseButtonWheelUp {
			s.top -= 3
			if s.top < 0 {
				s.top = 0
			}
		}
		if m.Button == tea.MouseButtonWheelDown {
			s.top += 3
			s = s.clampTop()
			if s.top+s.chatViewHeight() >= s.chatLen() {
				s.follow = true
				s = s.stick()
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
	case g.kind == layoutSplit && m.X <= leftW || g.kind == layoutSingle && s.focus == focusPeers:
		item, ok := s.leftRowAt(m.Y)
		s.focus = focusPeers
		s.hint = ""
		if ok && item.selIndex >= 0 {
			if item.selIndex == s.sel {
				next, in := s.openSelected()
				return next, in, nil
			}
			s.sel = item.selIndex
		}
	default:
		if m.Y < s.rightHeaderLines()+len(s.pinnedWarnLines(g.rightW)) {
			return s.openModal(modalDetails, s.activeDetailsID()), intent{}, nil
		}
		if s.onboardingVisible() {
			if n := onboardingClick(m.Y); n != "" {
				next, in := s.prefillOnboarding(n)
				return next, in, nil
			}
		}
		s.focus = focusScroll
		s.hint = ""
	}
	return s, intent{}, nil
}

func onboardingClick(y int) string {
	switch y {
	case 6, 7:
		return "1"
	case 8, 9:
		return "2"
	case 10, 11, 12:
		return "3"
	default:
		return ""
	}
}

func (s screen) toastHit(x, y, width int) (uint64, bool) {
	if len(s.toasts) == 0 {
		return 0, false
	}
	g := s.layout()
	body := g.body
	header := s.rightHeaderLines()
	bottom := body - 1
	limit := len(s.toasts)
	avail := bottom - header
	if avail < 1 {
		return 0, false
	}
	if limit > avail {
		limit = avail
	}
	startToast := len(s.toasts) - limit
	for i := 0; i < limit; i++ {
		row := bottom - (limit - 1 - i)
		if y != row {
			continue
		}
		t := s.toasts[startToast+i]
		label := toastLabel(t)
		tw := displayWidth(label)
		if tw > width {
			tw = width
		}
		start := width - tw
		if x >= start {
			return t.id, true
		}
	}
	return 0, false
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
		return s.openSelected()
	case "a":
		if item, ok := s.selectedItem(); ok && item.kind == itemPeer && item.peer.invite != "" {
			return s, intent{line: "accept " + item.peer.invite}
		}
	case "r":
		if item, ok := s.selectedItem(); ok && item.kind == itemPeer && item.peer.invite != "" {
			return s, intent{line: "reject " + item.peer.invite}
		}
	case "q":
		if s.showingLive() || s.phase == phaseChat {
			s.hint = "type /quit to leave chat"
			return s, intent{}
		}
		if s.showingChannel() != "" || s.active.kind == viewAsync {
			s.hint = "type /lobby to return to Lobby"
			return s, intent{}
		}
		return s, intent{line: "quit"}
	case "l":
		s.focus = focusCompose
	case "?", "f1":
		return s.openModal(modalHelp, s.activeDetailsID()), intent{}
	case "i":
		if item, ok := s.selectedItem(); ok {
			return s.openModal(modalDetails, item.id), intent{}
		}
	case "s":
		return s.syncSelected()
	case "1", "2", "3":
		if s.onboardingVisible() {
			return s.prefillOnboarding(k.String())
		}
	case "[":
		s = s.jumpSection(-1)
	case "]":
		s = s.jumpSection(1)
	case ":", "/":
		s.focus = focusCompose
		if s.compose == "" {
			s = s.insert(k.String())
		}
	case "g":
		s.top = 0
		s.follow = false
	case "G":
		s.follow = true
		s = s.stick()
	case "pgdown", "pgup":
		next, _ := reduceScroll(s, k)
		return next, intent{}
	}
	return s, intent{}
}

func (s screen) openSelected() (screen, intent) {
	item, ok := s.selectedItem()
	if !ok {
		return s, intent{}
	}
	s = s.saveDraft()
	switch item.kind {
	case itemLobby:
		s.active = viewRef{kind: viewLobby}
		s.openChannel = ""
		s.focus = focusScroll
		s = s.restoreDraft()
		return s, intent{}
	case itemChannel:
		s.active = viewRef{kind: viewChannel, id: item.channel.id}
		s.openChannel = item.channel.id
		s.channelUnread[item.channel.id] = 0
		if s.channelWritable(item.channel) {
			s.focus = focusCompose
		} else {
			s.focus = focusScroll
		}
		s = s.restoreDraft()
		if item.channel.removed {
			return s, intent{}
		}
		s.syncing = item.channel.id
		return s, intent{line: "channel sync " + item.channel.id}
	case itemPeer:
		row := item.peer
		if id := s.liveIDFor(row.key); id != "" {
			s.active = viewRef{kind: viewLive, id: row.key}
			s.openChannel = ""
			s.focus = focusCompose
			s.phase = phaseChat
			s = s.restoreDraft()
			return s, intent{line: "/focus " + string(id)}
		}
		if s.snap.offlinePeers[row.key] {
			s.active = viewRef{kind: viewAsync, id: row.key}
			s.openChannel = ""
			s.focus = focusCompose
			s = s.restoreDraft()
			return s, intent{}
		}
		s.openChannel = ""
		s.phase = phaseConnecting
		s.hint = "connecting"
		target := row.key
		if row.address != "" && strings.Contains(row.address, "@") {
			target = row.address
		}
		return s, intent{line: "connect " + target}
	}
	return s, intent{}
}

func (s screen) syncSelected() (screen, intent) {
	item, ok := s.selectedItem()
	if !ok {
		return s, intent{}
	}
	if item.kind == itemLobby {
		s.syncing = "all"
		return s, intent{line: "channel sync"}
	}
	if item.kind == itemChannel {
		s.syncing = item.channel.id
		return s, intent{line: "channel sync " + item.channel.id}
	}
	return s, intent{}
}

func (s screen) jumpSection(dir int) screen {
	items := s.selectableItems()
	if len(items) == 0 {
		return s
	}
	cur, _ := s.selectedItem()
	if dir > 0 {
		for _, item := range items {
			if item.selIndex > s.sel && item.kind != cur.kind {
				s.sel = item.selIndex
				return s
			}
		}
		s.sel = items[len(items)-1].selIndex
		return s
	}
	for i := len(items) - 1; i >= 0; i-- {
		if items[i].selIndex < s.sel && items[i].kind != cur.kind {
			s.sel = items[i].selIndex
			return s
		}
	}
	s.sel = 0
	return s
}

func (s screen) prefillOnboarding(n string) (screen, intent) {
	text := onboardingPrefill(n)
	if text == "" {
		return s, intent{}
	}
	if strings.TrimSpace(s.compose) != "" {
		s.hint = "draft kept — clear it with Ctrl+U"
		if s.ascii {
			s.hint = "draft kept - clear it with Ctrl+U"
		}
		return s, intent{}
	}
	s.compose = text
	s.cursor = graphemeCount(text)
	s.focus = focusCompose
	return s, intent{}
}

func (s screen) saveDraft() screen {
	if s.drafts == nil {
		s.drafts = map[string]draft{}
	}
	s.drafts[s.viewID()] = draft{text: s.compose, cursor: s.cursor}
	return s
}

func (s screen) restoreDraft() screen {
	d := s.drafts[s.viewID()]
	s.compose = d.text
	s.cursor = d.cursor
	return s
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
	case "enter":
		s.focus = focusCompose
	case "?", "f1":
		return s.openModal(modalHelp, s.activeDetailsID()), intent{}
	case "i", "f2":
		return s.openModal(modalDetails, s.activeDetailsID()), intent{}
	case "s":
		if id := s.showingChannel(); id != "" {
			s.syncing = id
			return s, intent{line: "channel sync " + id}
		}
	case "1", "2", "3":
		if s.onboardingVisible() {
			return s.prefillOnboarding(k.String())
		}
	case ":", "/":
		s.focus = focusCompose
		if s.compose == "" {
			s = s.insert(k.String())
		}
	case "l":
		s.focus = focusCompose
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
		parsed := parseDeskLine(line)
		if parsed.help {
			s.compose = ""
			s.cursor = 0
			return s.openModal(modalHelp, s.activeDetailsID()), intent{}, nil
		}
		if parsed.details {
			s.compose = ""
			s.cursor = 0
			return s.openModal(modalDetails, s.activeDetailsID()), intent{}, nil
		}
		if parsed.lobby {
			s.compose = ""
			s.cursor = 0
			s = s.saveDraft()
			s.active = viewRef{kind: viewLobby}
			s.openChannel = ""
			s.phase = phaseLobby
			s = s.restoreDraft()
			return s, intent{}, nil
		}
		if parsed.unknown {
			s.hint = "unknown command"
			return s, intent{}, nil
		}
		if parsed.command {
			s.compose = ""
			s.cursor = 0
			if s.phase != phaseChat && strings.HasPrefix(parsed.text, "connect ") {
				s.phase = phaseConnecting
				s.hint = "connecting"
			}
			return s, intent{line: parsed.text}, nil
		}
		return s.submitActiveMessage(line, parsed.text)
	case "backspace":
		s = s.deleteBack()
	case "left":
		if s.cursor > 0 {
			s.cursor--
		}
	case "right":
		if s.cursor < graphemeCount(s.compose) {
			s.cursor++
		}
	case " ":
		s = s.insertWritable(" ")
	default:
		if k.Type == tea.KeyRunes {
			text := string(k.Runes)
			if k.Paste {
				text = sanitizePaste(text)
			}
			if text != "" {
				s = s.insertWritable(text)
			}
		}
	}
	return s, intent{}, nil
}

func (s screen) submitActiveMessage(line, text string) (screen, intent, tea.Cmd) {
	if id := s.showingChannel(); id != "" {
		ch, _ := s.channelByID(id)
		if !s.channelWritable(ch) {
			s.hint = s.readOnlyPlaceholder()
			return s, intent{}, nil
		}
		if s.composeSendBlocked(line) {
			next, cmd := s.pushToast(toastError, sendBlockedToast(blockedNamesFromScreen(s), s.ascii))
			return next, intent{}, cmd
		}
		s.compose = ""
		s.cursor = 0
		return s, intent{line: "channel send " + id + " " + text}, nil
	}
	if s.active.kind == viewAsync {
		if s.composeSendBlocked(line) {
			next, cmd := s.pushToast(toastError, sendBlockedToast(blockedNamesFromScreen(s), s.ascii))
			return next, intent{}, cmd
		}
		if !s.snap.mailboxOn && s.app != nil {
			s.hint = "start error: mailbox is off"
			return s, intent{}, nil
		}
		s.compose = ""
		s.cursor = 0
		return s, intent{line: "start " + s.active.id + " " + text}, nil
	}
	if s.showingLive() || (s.phase == phaseChat && s.active.kind != viewChannel && s.active.kind != viewAsync) {
		if s.composeSendBlocked(line) {
			next, cmd := s.pushToast(toastError, sendBlockedToast(blockedNamesFromScreen(s), s.ascii))
			return next, intent{}, cmd
		}
		s.compose = ""
		s.cursor = 0
		return s, intent{line: text}, nil
	}
	s.hint = "unknown command"
	return s, intent{}, nil
}

func (s screen) insertWritable(text string) screen {
	if id := s.showingChannel(); id != "" {
		if ch, ok := s.channelByID(id); ok && !s.channelWritable(ch) && s.compose == "" {
			if text != ":" && text != "/" && !strings.HasPrefix(text, ":") && !strings.HasPrefix(text, "/") {
				s.hint = s.readOnlyPlaceholder()
				return s
			}
		}
	}
	return s.insert(text)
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
		s = s.selectID(peerItemID(key))
		return s
	}
	if state == "" {
		state = "request"
	}
	s.rows = append(rows, row{key: key, state: state, address: address, invite: invite})
	s = s.selectID(peerItemID(key))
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
	return s.showingChannel() != "" || s.showingLive() || s.active.kind == viewAsync
}

func (s screen) showingChannel() string {
	if s.active.kind == viewChannel && s.active.id != "" {
		return s.active.id
	}
	return s.openChannel
}

func (s screen) showingLive() bool {
	if s.showingChannel() != "" || s.active.kind == viewAsync {
		return false
	}
	if s.active.kind == viewLive {
		return true
	}
	return s.snap.focused && s.active.kind == viewLobby && s.phase == phaseChat
}

func (s screen) activePeerKey() string {
	if s.active.kind == viewLive || s.active.kind == viewAsync {
		return s.active.id
	}
	if s.showingLive() {
		return s.snap.focusedPeer
	}
	return ""
}

func (s screen) viewID() string {
	if id := s.showingChannel(); id != "" {
		return "channel:" + id
	}
	if s.active.kind == viewAsync {
		return "async:" + s.active.id
	}
	if s.showingLive() {
		return "live:" + s.activePeerKey()
	}
	return "lobby"
}

func (s screen) pinnedWarnLines(width int) []string {
	narrow := width < 44 || s.height < 24
	var out []string
	if pending := s.activePending(); len(pending) > 0 {
		out = keyChangeWarningLines(pending, s.snap, width, narrow, s.ascii)
	} else if s.snap.identityMismatch {
		out = identityMismatchLines(narrow, width)
	} else if s.conversationOpen() && s.openChannel == "" && cryptoForPeer(s.snap, s.snap.focusedPeer) == cryptoClassic {
		out = []string{fallbackWarnLine(narrow, s.ascii, width)}
	}
	return append(out, liveHandshakeWarnLines(s.snap.liveNotes, width)...)
}

func liveHandshakeWarnLines(notes []string, width int) []string {
	if len(notes) == 0 {
		return nil
	}
	if len(notes) > 4 {
		notes = notes[len(notes)-4:]
	}
	out := make([]string, 0, len(notes))
	inner := width - 1
	if inner < 1 {
		inner = 1
	}
	for _, note := range notes {
		text := sanitizeDisplay(strings.TrimSpace(note))
		if text == "" {
			continue
		}
		for _, line := range wrapText(text, inner) {
			out = append(out, padDisplay(" "+line, width))
		}
	}
	return out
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
	if id := s.showingChannel(); id != "" {
		ch, ok := s.channelByID(id)
		if !ok {
			return nil
		}
		if len(ch.messages) == 0 {
			return []string{"(no messages)"}
		}
		out := make([]string, 0, len(ch.messages))
		for _, msg := range ch.messages {
			text := sanitizeDisplay(msg.text)
			if msg.sender == s.snap.ownKey {
				out = append(out, "you: "+text)
				continue
			}
			name := sanitizeDisplay(s.displayPeer(msg.sender))
			out = append(out, name+": "+text)
		}
		return out
	}
	if s.active.kind == viewAsync {
		lines := s.asyncLines[s.active.id]
		if len(lines) == 0 {
			return []string{"(no messages)"}
		}
		return lines
	}
	if s.showingLive() {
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
	n := graphemeCount(s.compose)
	if s.cursor > n {
		s.cursor = n
	}
	head := sliceGraphemes(s.compose, 0, s.cursor)
	tail := sliceGraphemes(s.compose, s.cursor, n)
	s.compose = head + text + tail
	s.cursor += graphemeCount(text)
	return s
}

func (s screen) deleteBack() screen {
	n := graphemeCount(s.compose)
	if s.cursor == 0 || n == 0 {
		return s
	}
	if s.cursor > n {
		s.cursor = n
	}
	s.compose = sliceGraphemes(s.compose, 0, s.cursor-1) + sliceGraphemes(s.compose, s.cursor, n)
	s.cursor--
	return s
}

func (s screen) channelHeaderLine2(ch channelSnap, narrow bool) string {
	if ch.syncErr != "" {
		return "MLS-classical · sync failed"
	}
	if ch.removed {
		return "MLS-classical · removed"
	}
	count := len(ch.members)
	memberWord := "members"
	if count == 1 {
		memberWord = "member"
	}
	if ch.mode == "broadcast" {
		role := "sub (read-only)"
		if s.channelRole(ch) == "pub" {
			role = "pub"
		} else if !ch.roleOK {
			role = "role unknown"
		}
		if narrow {
			return "MLS-classical · " + role
		}
		return "MLS-classical · " + role + " · " + itoa(count) + " " + memberWord + " · epoch " + itoa(int(ch.epoch))
	}
	role := "member"
	for _, admin := range ch.admins {
		if admin == s.snap.ownKey {
			role = "admin"
			break
		}
	}
	if narrow {
		line := "MLS-classical · group"
		extra := " · " + itoa(count) + " " + memberWord
		return line + extra
	}
	return "MLS-classical · group · " + itoa(count) + " " + memberWord + " · epoch " + itoa(int(ch.epoch)) + " · " + role
}

func (s screen) chatLines(width, n int) []chatCell {
	out := make([]chatCell, n)
	header := s.rightHeaderLines()
	warns := s.pinnedWarnLines(width)
	if id := s.showingChannel(); id != "" {
		ch, _ := s.channelByID(id)
		name := ch.label
		if name == "" {
			name = ch.id
		}
		if ch.mode == "broadcast" {
			name = channelGlyph(ch, s.ascii)[:len(channelGlyph(ch, s.ascii))-1] + " " + name
		} else {
			name = "# " + name
		}
		kind, verified, total := verifyForMembers(s.snap, ch.members, ch.membersOK)
		verify := verifyHeader(kind, verified, total, true, s.ascii)
		narrow := width < 44
		if narrow && ch.mode == "broadcast" {
			role := "sub (read-only)"
			if s.channelRole(ch) == "pub" {
				role = "pub"
			}
			out[0] = chatCell{text: layoutHeaderLine(" "+sanitizeDisplay(name), role, width, ellipsisGlyph(s.ascii))}
			if header > 1 && n > 1 {
				out[1] = chatCell{text: layoutHeaderLine(" MLS-classical", verify, width, ellipsisGlyph(s.ascii))}
			}
		} else {
			out[0] = chatCell{text: conversationTitle(name, "", false, narrow, s.ascii, width, verify)}
			if header > 1 && n > 1 {
				out[1] = chatCell{text: padDisplay(" "+s.channelHeaderLine2(ch, narrow), width)}
			}
		}
	} else if s.conversationOpen() {
		peer := s.activePeerKey()
		if peer == "" {
			peer = s.snap.focusedPeer
		}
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
	} else if s.onboardingVisible() {
		out[0] = chatCell{text: padDisplay(" Lobby", width)}
		onboard := s.onboardingLines(width)
		for i, line := range onboard {
			if i+1 < n {
				out[i+1] = chatCell{text: line}
			}
		}
		start := 1 + len(onboard)
		for i, line := range warns {
			idx := start + i
			if idx < n {
				out[idx] = chatCell{text: line, role: "warn"}
			}
		}
		return out
	} else {
		out[0] = chatCell{text: padDisplay(" Lobby", width)}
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
	if s.conversationOpen() && s.follow {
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

func (s screen) focusWord() string {
	if s.modal == modalHelp {
		return "help"
	}
	if s.modal == modalDetails {
		return "details"
	}
	switch s.focus {
	case focusCompose:
		return "compose"
	case focusScroll:
		return "chat"
	default:
		return "list"
	}
}

func (s screen) statusText() string {
	word := s.focusWord()
	parts := []string{word}
	if s.hint != "" {
		parts = append(parts, s.hint)
	} else if s.loading {
		parts = append(parts, "loading")
	} else if s.syncing != "" {
		parts = append(parts, "syncing "+s.syncing)
	} else if s.phase == phaseConnecting {
		parts = append(parts, "connecting")
	}
	if n := pendingCount(s.snap.pending); n > 0 && len(s.activePending()) == 0 {
		parts = append(parts, keyChangeStatus(n))
	} else if len(s.activePending()) > 0 {
		parts = append(parts, "! key changed")
	}
	if !s.snap.connected && s.snap.connectorURL != "" {
		if s.layout().narrowHeader {
			parts = append(parts, "! disconnected")
		} else {
			parts = append(parts, "! Connector: disconnected")
		}
	}
	if s.limitText != "" {
		parts = append(parts, s.limitText)
	}
	if s.modal == modalHelp || s.modal == modalDetails {
		parts = append(parts, "j/k scroll")
		if s.layout().width >= 70 {
			parts = append(parts, "PgUp/PgDn page")
		}
		parts = append(parts, "Esc close")
		return strings.Join(parts, "  ")
	}
	if s.onboardingVisible() && s.focus != focusCompose {
		parts = append(parts, "? help", "1-3 start", "l command", "Tab panes")
		return strings.Join(parts, "  ")
	}
	if id := s.showingChannel(); id != "" {
		if ch, ok := s.channelByID(id); ok && !s.channelWritable(ch) {
			parts = append(parts, "? help", "Tab panes", "i details", "Esc list")
			return strings.Join(parts, "  ")
		}
	}
	switch s.focus {
	case focusCompose, focusScroll:
		parts = append(parts, "F1 help", "Tab panes", "Enter send", "Esc list")
	default:
		parts = append(parts, "? help", "Tab panes")
	}
	return strings.Join(parts, "  ")
}

func (s screen) composeText() string {
	prompt := "› "
	cursor := "█"
	if s.ascii {
		prompt = "> "
		cursor = "_"
	}
	if s.modal != modalNone {
		return prompt + s.compose
	}
	if id := s.showingChannel(); id != "" && s.compose == "" {
		if ch, ok := s.channelByID(id); ok && !s.channelWritable(ch) {
			return s.readOnlyPlaceholder()
		}
	}
	if s.cursor > graphemeCount(s.compose) {
		s.cursor = graphemeCount(s.compose)
	}
	left := sliceGraphemes(s.compose, 0, s.cursor)
	right := sliceGraphemes(s.compose, s.cursor, graphemeCount(s.compose))
	if s.focus == focusCompose {
		return prompt + left + cursor + right
	}
	return prompt + s.compose
}

func (s screen) readOnlyPlaceholder() string {
	width := s.layout().width
	dash := "—"
	if s.ascii {
		dash = "-"
	}
	if id := s.showingChannel(); id != "" {
		if ch, ok := s.channelByID(id); ok && ch.removed {
			return "removed from channel " + dash + " : or / for commands"
		}
		if ch, ok := s.channelByID(id); ok && !ch.roleOK && ch.mode == "broadcast" {
			return "role unknown " + dash + " : or / for commands"
		}
	}
	switch {
	case width >= 49:
		return "  read-only broadcast " + dash + " press : or / for commands"
	case width >= 47:
		return "read-only broadcast " + dash + " press : or / for commands"
	default:
		return "  read-only " + dash + " press : or / for commands"
	}
}

func (s screen) overlayToasts(rows []string, width, body int) []string {
	if len(s.toasts) == 0 || width < 8 {
		return rows
	}
	g := s.layout()
	paneW := g.rightW
	if g.kind == layoutSingle {
		paneW = width
	}
	header := s.rightHeaderLines()
	warns := len(s.pinnedWarnLines(paneW))
	top := header + warns
	bottom := body - 1
	if bottom < top {
		return rows
	}
	avail := bottom - top + 1
	limit := len(s.toasts)
	if limit > avail {
		limit = avail
	}
	startToast := len(s.toasts) - limit
	for i := 0; i < limit; i++ {
		t := s.toasts[startToast+i]
		label := toastLabel(t)
		maxW := toastMaxW
		if strings.Contains(t.text, "key changed") {
			maxW = paneW
		}
		if !s.noColor {
			label = toastStyle(t.level).MaxWidth(maxW).Render(label)
		}
		y := bottom - (limit - 1 - i)
		if y < 0 || y >= len(rows) {
			continue
		}
		if g.kind == layoutSplit {
			left := g.leftW + 1
			base := rows[y]
			right := ""
			if displayWidth(base) > left {
				right = base[left:]
			}
			rows[y] = padDisplay(truncateDisplay(base, left, ""), left) + overlayRight(right, label, paneW)
			continue
		}
		rows[y] = overlayRight(rows[y], label, width)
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
