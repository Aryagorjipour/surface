package main

import "strings"

type modalKind uint8

const (
	modalNone modalKind = iota
	modalHelp
	modalDetails
)

type overlayGeom struct {
	x, y, w, h int
	innerW     int
	contentH   int
}

func (s screen) overlayBox() overlayGeom {
	g := s.layout()
	box := overlayGeom{}
	if g.kind == layoutSplit && g.width >= 70 {
		box.w = g.width - 4
		if box.w > 76 {
			box.w = 76
		}
		box.h = g.body - 2
		if box.h < 5 {
			box.h = 5
		}
		box.x = (g.width - box.w) / 2
		box.y = 1
	} else {
		box.w = g.width
		box.h = g.body
		box.x = 0
		box.y = 0
	}
	box.innerW = box.w - 4
	if box.innerW < 1 {
		box.innerW = 1
	}
	box.contentH = box.h - 3
	if box.contentH < 1 {
		box.contentH = 1
	}
	if s.modalWarnLine() != "" {
		box.contentH--
		if box.contentH < 1 {
			box.contentH = 1
		}
	}
	return box
}

func (s screen) modalWarnLine() string {
	if pending := s.activePending(); len(pending) > 0 {
		if len(pending) > 1 {
			return "! KEY CHANGED"
		}
		return "! KEY CHANGED — new key refused"
	}
	if s.snap.identityMismatch {
		return "! IDENTITY MISMATCH"
	}
	return ""
}

func (s screen) modalLines() []string {
	if s.modal == modalHelp {
		return helpContent(s.layout().width, s.ascii)
	}
	if s.modal == modalDetails {
		return s.detailsLines()
	}
	return nil
}

func (s screen) detailsLines() []string {
	target := s.modalTarget
	if target == "" {
		target = s.activeDetailsID()
	}
	if strings.HasPrefix(target, "channel:") {
		return s.channelDetails(strings.TrimPrefix(target, "channel:"))
	}
	if strings.HasPrefix(target, "peer:") {
		return s.peerDetails(strings.TrimPrefix(target, "peer:"))
	}
	return s.ownDetails()
}

func (s screen) activeDetailsID() string {
	switch s.active.kind {
	case viewChannel:
		return channelItemID(s.active.id)
	case viewLive, viewAsync:
		return peerItemID(s.active.id)
	default:
		if s.snap.focused && s.snap.focusedPeer != "" && s.openChannel == "" {
			return peerItemID(s.snap.focusedPeer)
		}
		return lobbyID()
	}
}

func (s screen) ownDetails() []string {
	key := s.snap.ownKey
	lines := []string{"Your identity"}
	if key == "" {
		lines = append(lines, "identity unavailable")
	} else {
		lines = append(lines, key)
	}
	lines = append(lines,
		"No session. Connect or start an async message.",
		"Internal reviews only; no external cryptographic audit yet. Connectors and relays can observe metadata.",
	)
	return lines
}

func cryptoDetails(kind cryptoKind) string {
	switch kind {
	case cryptoPQXDH:
		return "PQXDH: hybrid X25519 + ML-KEM-1024 initial handshake. Mailbox sealing uses hybrid HPKE. Ongoing Double Ratchet is classical. Identity signatures are Ed25519."
	case cryptoLive:
		return "wire-v2: classical X25519 live session. Applies to direct and relayed chats and to pairwise groups of up to 32 members."
	case cryptoLiveHybrid:
		return "wire-v3: hybrid X25519 + ML-KEM-1024 live session. Applies to direct and relayed chats and to pairwise groups of up to 32 members."
	case cryptoMLS:
		return "MLS-classical: RFC 9420 Suite 1, MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519. Classical cryptography."
	case cryptoClassic:
		return "X3DH: classical fallback. This session did not use ML-KEM-1024."
	case cryptoUnknown:
		return "Crypto mode unknown. No encryption mode is recorded for this session."
	default:
		return "No session. Connect or start an async message."
	}
}

func (s screen) peerDetails(key string) []string {
	name := sanitizeDisplay(s.displayPeer(key))
	lines := []string{name}
	if snapshotLabel(s.snap.labels, key, s.myKey) != "" {
		lines = append(lines, "Local label; display only")
	}
	lines = append(lines, key)
	kind := cryptoForPeer(s.snap, key)
	lines = append(lines, cryptoDetails(kind))
	switch verifyForPeer(s.snap, key) {
	case verifyOK:
		lines = append(lines, "Verified safety number. Compare it again if the key changes.")
	case verifyChanged:
		if p, ok := pendingForKey(s.snap.pending, key); ok {
			lines = append(lines, "key changed", "pinned "+p.oldKey, "presented "+p.newKey, "trust "+p.ref)
		} else {
			lines = append(lines, "key changed")
		}
	default:
		lines = append(lines, "Unverified. This key has not been verified by comparing safety numbers.")
	}
	if safety := s.snap.safety[key]; safety != "" {
		lines = append(lines, wrapSafety(safety)...)
		lines = append(lines, "safety "+key, "verify "+key, "unverify "+key)
	}
	if s.active.kind == viewAsync && s.active.id == key {
		lines = append(lines, "Each message sent here uses start <key> <text>.")
	}
	lines = append(lines, "Internal reviews only; no external cryptographic audit yet. Connectors and relays can observe metadata.")
	return lines
}

func wrapSafety(display string) []string {
	fields := strings.Fields(display)
	if len(fields) == 0 {
		return []string{display}
	}
	var lines []string
	cur := ""
	for i, part := range fields {
		next := part
		if cur != "" {
			next = cur + " " + part
		}
		if displayWidth(next) > 35 && cur != "" {
			lines = append(lines, cur)
			cur = part
			continue
		}
		cur = next
		if i == len(fields)-1 && cur != "" {
			lines = append(lines, cur)
		}
	}
	return lines
}

func (s screen) channelDetails(id string) []string {
	ch, ok := s.channelByID(id)
	if !ok {
		return []string{"channel error: unknown channel"}
	}
	name := ch.label
	if name == "" {
		name = ch.id
	}
	lines := []string{sanitizeDisplay(name), ch.id, cryptoDetails(cryptoMLS)}
	kind, verified, total := verifyForMembers(s.snap, ch.members, ch.membersOK)
	lines = append(lines, verifyHeader(kind, verified, total, true, s.ascii))
	mode := ch.mode
	if mode == "" {
		mode = "group"
	}
	role := "member"
	if s.channelRole(ch) == "pub" {
		role = "pub"
	} else if s.channelRole(ch) == "sub" {
		role = "sub"
	}
	for _, admin := range ch.admins {
		if admin == s.snap.ownKey {
			role = "admin"
			break
		}
	}
	count := len(ch.members)
	memberWord := "members"
	if count == 1 {
		memberWord = "member"
	}
	lines = append(lines, "MLS-classical · "+mode+" · "+itoa(count)+" "+memberWord+" · epoch "+itoa(int(ch.epoch))+" · "+role)
	if ch.syncErr != "" {
		lines = append(lines, "channel error: "+ch.syncErr)
	}
	self := s.snap.ownKey
	for _, member := range ch.members {
		if member == self {
			continue
		}
		state := "unverified"
		switch verifyForPeer(s.snap, member) {
		case verifyOK:
			state = "verified"
		case verifyChanged:
			state = "key changed"
			if p, ok := pendingForKey(s.snap.pending, member); ok {
				lines = append(lines, "member "+member+" "+state, "trust "+p.ref, "channel remove "+id+" "+member)
				continue
			}
		}
		lines = append(lines, "member "+member+" "+state)
	}
	lines = append(lines, "Internal reviews only; no external cryptographic audit yet. Connectors and relays can observe metadata.")
	return lines
}

func (s screen) drawOverlay(rows []string, width int) []string {
	if s.modal == modalNone {
		return rows
	}
	box := s.overlayBox()
	title := "Help"
	if s.modal == modalDetails {
		title = "Details"
	}
	tl, tr, bl, br, h, v := "┌", "┐", "└", "┘", "─", "│"
	if s.ascii {
		tl, tr, bl, br, h, v = "+", "+", "+", "+", "-", "|"
	}
	inner := box.w - 2
	if inner < 1 {
		inner = 1
	}
	closeCtl := " [x] "
	prefix := tl + h + " " + title + " "
	remain := box.w - displayWidth(prefix) - displayWidth(closeCtl) - 2
	if remain < 0 {
		remain = 0
	}
	top := prefix + strings.Repeat(h, remain) + closeCtl + h + tr
	top = padDisplay(truncateDisplay(top, box.w, ""), box.w)
	content := s.modalLines()
	warn := s.modalWarnLine()
	visible := box.contentH
	topIdx := s.modalTop
	maxTop := len(content) - visible
	if maxTop < 0 {
		maxTop = 0
	}
	if topIdx > maxTop {
		topIdx = maxTop
	}
	if topIdx < 0 {
		topIdx = 0
	}
	body := make([]string, 0, box.h)
	body = append(body, top)
	if warn != "" {
		body = append(body, v+" "+padDisplay(truncateDisplay(warn, box.innerW, ellipsisGlyph(s.ascii)), box.innerW)+" "+v)
	}
	for i := 0; i < visible; i++ {
		line := ""
		if topIdx+i < len(content) {
			line = content[topIdx+i]
		}
		body = append(body, v+" "+padDisplay(truncateDisplay(sanitizeDisplay(line), box.innerW, ellipsisGlyph(s.ascii)), box.innerW)+" "+v)
	}
	from := topIdx + 1
	to := topIdx + visible
	if to > len(content) {
		to = len(content)
	}
	if len(content) == 0 {
		from = 0
	}
	footer := "j/k " + itoa(from) + "-" + itoa(to) + "/" + itoa(len(content))
	closeHint := "Esc / ? close"
	if box.w >= 70 {
		footer = "j/k scroll  " + itoa(from) + "-" + itoa(to) + " of " + itoa(len(content))
		closeHint = "Esc / ? / F1 close"
	}
	footInner := padDisplay(footer, max(1, box.innerW-displayWidth(closeHint)-1)) + " " + closeHint
	body = append(body, v+" "+padDisplay(footInner, box.innerW)+" "+v)
	bottom := bl + strings.Repeat(h, inner) + br
	body = append(body, padDisplay(bottom, box.w))
	for i, line := range body {
		y := box.y + i
		if y < 0 || y >= len(rows) {
			continue
		}
		rows[y] = overlayAt(rows[y], line, box.x, width)
	}
	return rows
}

func overlayAt(base, overlay string, x, width int) string {
	if x < 0 {
		x = 0
	}
	left := ""
	if x > 0 {
		left = padDisplay(truncateDisplay(base, x, ""), x)
	}
	rest := width - x - displayWidth(overlay)
	right := ""
	if rest > 0 {
		right = strings.Repeat(" ", rest)
	}
	return padDisplay(left+overlay+right, width)
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
