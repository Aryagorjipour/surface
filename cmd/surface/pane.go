package main

import "strings"

type itemKind uint8

const (
	itemLobby itemKind = iota
	itemHeader
	itemEmpty
	itemBlank
	itemPeer
	itemChannel
)

type listItem struct {
	kind     itemKind
	id       string
	label    string
	peer     row
	channel  channelSnap
	selIndex int
}

func lobbyID() string { return "lobby" }

func peerItemID(key string) string { return "peer:" + key }

func channelItemID(id string) string { return "channel:" + id }

func (s screen) leftItems() []listItem {
	g := s.layout()
	gap := g.kind == layoutSplit && g.width >= 70 && g.height >= 24
	items := []listItem{{kind: itemLobby, id: lobbyID(), label: "Lobby", selIndex: 0}}
	sel := 1
	items = append(items, listItem{kind: itemHeader, label: "Peers", selIndex: -1})
	if len(s.rows) == 0 {
		items = append(items, listItem{kind: itemEmpty, label: "  (no peers)", selIndex: -1})
	}
	for _, r := range s.rows {
		items = append(items, listItem{kind: itemPeer, id: peerItemID(r.key), peer: r, selIndex: sel})
		sel++
	}
	if gap {
		items = append(items, listItem{kind: itemBlank, selIndex: -1})
	}
	items = append(items, listItem{kind: itemHeader, label: "Channels", selIndex: -1})
	if len(s.snap.channels) == 0 {
		items = append(items, listItem{kind: itemEmpty, label: "  (no channels)", selIndex: -1})
	}
	for _, ch := range s.snap.channels {
		items = append(items, listItem{kind: itemChannel, id: channelItemID(ch.id), channel: ch, selIndex: sel})
		sel++
	}
	return items
}

func (s screen) selectableItems() []listItem {
	var out []listItem
	for _, item := range s.leftItems() {
		if item.selIndex >= 0 {
			out = append(out, item)
		}
	}
	return out
}

func (s screen) listLen() int {
	return len(s.selectableItems())
}

func (s screen) selectedItem() (listItem, bool) {
	items := s.selectableItems()
	if s.sel < 0 || s.sel >= len(items) {
		return listItem{}, false
	}
	return items[s.sel], true
}

func (s screen) selectID(id string) screen {
	for _, item := range s.selectableItems() {
		if item.id == id {
			s.sel = item.selIndex
			return s
		}
	}
	return s
}

func (s screen) clampSelection() screen {
	n := s.listLen()
	if n == 0 {
		s.sel = 0
		return s
	}
	if s.sel >= n {
		s.sel = n - 1
	}
	if s.sel < 0 {
		s.sel = 0
	}
	return s
}

func unreadText(n int) string {
	if n <= 0 {
		return ""
	}
	if n > 99 {
		return "99+"
	}
	return itoa(n)
}

func channelGlyph(ch channelSnap, ascii bool) string {
	if ch.mode == "broadcast" {
		if ascii {
			return "~ "
		}
		return "→ "
	}
	return "# "
}

func (s screen) channelRole(ch channelSnap) string {
	if ch.mode != "broadcast" {
		return ""
	}
	if !ch.roleOK {
		return ""
	}
	self := s.snap.ownKey
	for _, pub := range ch.publishers {
		if pub == self {
			return "pub"
		}
	}
	return "sub"
}

func (s screen) channelWritable(ch channelSnap) bool {
	if ch.removed {
		return false
	}
	if ch.mode == "broadcast" {
		if !ch.roleOK {
			return false
		}
		return s.channelRole(ch) == "pub"
	}
	return true
}

func (s screen) formatPeerItem(item listItem, width int, cursor bool) string {
	mark := "  "
	if cursor && s.focus == focusPeers && s.modal == modalNone {
		if s.ascii {
			mark = "> "
		} else {
			mark = "▸ "
		}
	} else if s.activePeerKey() == item.peer.key && item.peer.key != "" {
		if s.ascii {
			mark = "* "
		} else {
			mark = "• "
		}
	}
	name := sanitizeDisplay(s.displayPeer(item.peer.key))
	if s.ascii {
		name = strings.ReplaceAll(name, "…", "...")
	}
	code := cryptoCode(cryptoForPeer(s.snap, item.peer.key))
	glyph := verifyGlyph(verifyForPeer(s.snap, item.peer.key), s.ascii)
	unread := unreadText(s.snap.liveUnread[item.peer.key])
	return formatListRow(mark, "", name, "", code, glyph, unread, width, s.ascii, s.layout().leftW >= 22)
}

func (s screen) formatChannelItem(item listItem, width int, cursor bool) string {
	ch := item.channel
	mark := "  "
	open := s.openChannel == ch.id
	if cursor && s.focus == focusPeers && s.modal == modalNone {
		if s.ascii {
			mark = "> "
		} else {
			mark = "▸ "
		}
	} else if open {
		if s.ascii {
			mark = "* "
		} else {
			mark = "• "
		}
	}
	name := ch.label
	if name == "" {
		name = ch.id
	}
	name = sanitizeDisplay(name)
	kind, _, _ := verifyForMembers(s.snap, ch.members, ch.membersOK)
	role := s.channelRole(ch)
	unread := unreadText(s.channelUnread[ch.id])
	return formatListRow(mark, channelGlyph(ch, s.ascii), name, role, cryptoCode(cryptoMLS), verifyGlyph(kind, s.ascii), unread, width, s.ascii, s.layout().leftW >= 22)
}

func formatListRow(mark, glyph, name, role, code, verify, unread string, width int, ascii, standard bool) string {
	if width < 1 {
		return ""
	}
	suffix := " " + code + " " + verify
	if ascii {
		suffix = " " + code + verify
	}
	rolePart := ""
	if role != "" && standard {
		rolePart = role + " "
	}
	unreadPart := ""
	if unread != "" {
		unreadPart = " " + unread
	}
	budget := width - displayWidth(mark) - displayWidth(glyph) - displayWidth(rolePart) - displayWidth(suffix) - displayWidth(unreadPart)
	if budget < 3 && unread != "" && !standard {
		unreadPart = " +"
		budget = width - displayWidth(mark) - displayWidth(glyph) - displayWidth(rolePart) - displayWidth(suffix) - displayWidth(unreadPart)
	}
	if role != "" && !standard {
		if budget-displayWidth(role)-1 >= 5 {
			rolePart = role + " "
			budget -= displayWidth(rolePart)
		}
	}
	if budget < 1 {
		budget = 1
	}
	if displayWidth(name) > budget {
		name = truncateDisplay(name, budget, ellipsisGlyph(ascii))
	}
	pad := budget - displayWidth(name)
	if pad < 0 {
		pad = 0
	}
	line := mark + glyph + name + strings.Repeat(" ", pad) + rolePart + suffix + unreadPart
	return padDisplay(line, width)
}

func (s screen) peerLines(width, n int) []string {
	out := make([]string, n)
	items := s.leftItems()
	top := s.leftTop
	if top < 0 {
		top = 0
	}
	if top > len(items) {
		top = len(items)
	}
	var visible []listItem
	if top < len(items) {
		visible = items[top:]
	}
	for i := 0; i < n; i++ {
		if i >= len(visible) {
			out[i] = padDisplay("", width)
			continue
		}
		item := visible[i]
		switch item.kind {
		case itemLobby:
			mark := "  "
			if item.selIndex == s.sel && s.focus == focusPeers && s.modal == modalNone {
				if s.ascii {
					mark = "> "
				} else {
					mark = "▸ "
				}
			} else if s.active.kind == viewLobby {
				if s.ascii {
					mark = "* "
				} else {
					mark = "• "
				}
			}
			line := mark + "Lobby"
			if s.focus == focusPeers && item.selIndex == s.sel && s.active.kind == viewLobby {
				line = mark + "Lobby"
			}
			out[i] = padDisplay(line, width)
		case itemHeader:
			out[i] = padDisplay(item.label, width)
		case itemEmpty:
			out[i] = padDisplay(item.label, width)
		case itemBlank:
			out[i] = padDisplay("", width)
		case itemPeer:
			out[i] = s.formatPeerItem(item, width, item.selIndex == s.sel)
		case itemChannel:
			out[i] = s.formatChannelItem(item, width, item.selIndex == s.sel)
		}
	}
	return out
}

func (s screen) leftRowAt(y int) (listItem, bool) {
	items := s.leftItems()
	idx := s.leftTop + y
	if idx < 0 || idx >= len(items) {
		return listItem{}, false
	}
	return items[idx], true
}
