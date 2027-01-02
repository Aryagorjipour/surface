package main

import (
	"os"
	"strings"
	"unicode"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

type cryptoKind uint8

const (
	cryptoNone cryptoKind = iota
	cryptoLive
	cryptoLiveHybrid
	cryptoPQXDH
	cryptoClassic
	cryptoUnknown
	cryptoMLS
)

type verifyKind uint8

const (
	verifyUnverified verifyKind = iota
	verifyOK
	verifyChanged
	verifyNone
)

type channelSnap struct {
	id         string
	label      string
	mode       string
	members    []string
	membersOK  bool
	epoch      uint64
	publishers []string
	admins     []string
	removed    bool
	roleOK     bool
	messages   []channelMsg
	syncErr    string
}

type channelMsg struct {
	sender string
	text   string
}

func detectASCII() bool {
	if os.Getenv("SURFACE_ASCII") == "1" {
		return true
	}
	if os.Getenv("TERM") == "dumb" {
		return true
	}
	for _, key := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		value := strings.TrimSpace(os.Getenv(key))
		if value == "" {
			continue
		}
		upper := strings.ToUpper(value)
		return !strings.Contains(upper, "UTF-8") && !strings.Contains(upper, "UTF8")
	}
	return false
}

func detectNoColor() bool {
	return os.Getenv("NO_COLOR") != ""
}

func sanitizeDisplay(text string) string {
	if text == "" {
		return ""
	}
	text = ansi.Strip(text)
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		if r >= 0x202A && r <= 0x202E {
			continue
		}
		if r >= 0x2066 && r <= 0x2069 {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func displayWidth(text string) int {
	return lipgloss.Width(text)
}

func padDisplay(text string, width int) string {
	if width <= 0 {
		return ""
	}
	w := displayWidth(text)
	if w > width {
		return ansi.Truncate(text, width, "")
	}
	return text + strings.Repeat(" ", width-w)
}

func truncateDisplay(text string, width int, ellipsis string) string {
	if width <= 0 {
		return ""
	}
	if displayWidth(text) <= width {
		return text
	}
	ew := displayWidth(ellipsis)
	if width <= ew {
		return ansi.Truncate(ellipsis, width, "")
	}
	return ansi.Truncate(text, width-ew, "") + ellipsis
}

func sepDot(ascii bool) string {
	if ascii {
		return " - "
	}
	return " · "
}

func ellipsisGlyph(ascii bool) string {
	if ascii {
		return "..."
	}
	return "…"
}

func pendingForKey(pending []pendingPin, key string) (pendingPin, bool) {
	for _, p := range pending {
		if pendingAppliesTo(p, key) {
			return p, true
		}
	}
	return pendingPin{}, false
}

func pendingCount(pending []pendingPin) int {
	return len(pending)
}

func cryptoForPeer(snap deskSnapshot, key string) cryptoKind {
	if key == "" {
		return cryptoNone
	}
	if snap.liveIDs[key] != "" {
		if snap.liveWires[key] == session.WireVersionV3 {
			return cryptoLiveHybrid
		}
		return cryptoLive
	}
	if snap.offlinePeers[key] {
		switch snap.sessionModes[key] {
		case sessionModePQXDH:
			return cryptoPQXDH
		case sessionModeClassicX3DH:
			return cryptoClassic
		default:
			return cryptoUnknown
		}
	}
	return cryptoNone
}

func verifyForPeer(snap deskSnapshot, key string) verifyKind {
	if key == "" {
		return verifyUnverified
	}
	if _, ok := pendingForKey(snap.pending, key); ok {
		return verifyChanged
	}
	if snap.verified[key] {
		return verifyOK
	}
	return verifyUnverified
}

func otherMembers(members []string, self string) []string {
	out := make([]string, 0, len(members))
	seen := map[string]struct{}{}
	for _, key := range members {
		if key == "" || key == self {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out
}

func verifyForMembers(snap deskSnapshot, members []string, membersOK bool) (verifyKind, int, int) {
	if !membersOK {
		return verifyUnverified, 0, 0
	}
	others := otherMembers(members, snap.ownKey)
	if len(others) == 0 {
		return verifyNone, 0, 0
	}
	verified := 0
	changed := false
	for _, key := range others {
		switch verifyForPeer(snap, key) {
		case verifyChanged:
			changed = true
		case verifyOK:
			verified++
		}
	}
	if changed {
		return verifyChanged, verified, len(others)
	}
	if verified == len(others) {
		return verifyOK, verified, len(others)
	}
	return verifyUnverified, verified, len(others)
}

func cryptoCode(kind cryptoKind) string {
	switch kind {
	case cryptoLive:
		return "v2"
	case cryptoLiveHybrid:
		return "v3"
	case cryptoPQXDH:
		return "PQ"
	case cryptoClassic:
		return "X3"
	case cryptoMLS:
		return "ML"
	default:
		return "--"
	}
}

func cryptoHeader(kind cryptoKind, narrow, ascii, resume bool) string {
	dot := sepDot(ascii)
	switch kind {
	case cryptoLive:
		state := "live"
		if resume {
			state = "reconnecting"
		}
		if narrow {
			return "wire-v2" + dot + "classical" + dot + state
		}
		return "wire-v2" + dot + "classical X25519" + dot + state
	case cryptoLiveHybrid:
		state := "live"
		if resume {
			state = "reconnecting"
		}
		if narrow {
			return "wire-v3" + dot + "hybrid" + dot + state
		}
		return "wire-v3" + dot + "hybrid X25519+ML-KEM-1024" + dot + state
	case cryptoPQXDH:
		if narrow {
			return "PQXDH" + dot + "hybrid start"
		}
		return "PQXDH" + dot + "hybrid start" + dot + "classical ratchet"
	case cryptoClassic:
		return "! X3DH" + dot + "classical fallback"
	case cryptoUnknown:
		return "async" + dot + "crypto unknown"
	case cryptoMLS:
		return "MLS-classical"
	default:
		return ""
	}
}

func verifyHeader(kind verifyKind, verified, total int, group, ascii bool) string {
	if kind == verifyNone {
		return "no other members"
	}
	mark := verifyGlyph(kind, ascii)
	word := "unverified"
	switch kind {
	case verifyOK:
		word = "verified"
	case verifyChanged:
		word = "key changed"
	}
	text := mark + " " + word
	if group && kind != verifyChanged && total > 0 {
		text += " " + itoa(verified) + "/" + itoa(total)
	}
	return text
}

func verifyGlyph(kind verifyKind, ascii bool) string {
	switch kind {
	case verifyOK:
		if ascii {
			return "[v]"
		}
		return "✓"
	case verifyChanged:
		if ascii {
			return "[!]"
		}
		return "!"
	case verifyNone:
		return "-"
	default:
		if ascii {
			return "[?]"
		}
		return "?"
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func shortKeyMode(key string, ascii bool) string {
	text := shortKey(key)
	if ascii {
		return strings.ReplaceAll(text, "…", "...")
	}
	return text
}

func layoutHeaderLine(left, right string, width int, ellipsis string) string {
	if width <= 0 {
		return ""
	}
	right = strings.TrimSpace(right)
	left = strings.TrimRight(left, " ")
	rw := displayWidth(right)
	if rw >= width {
		return padDisplay(truncateDisplay(right, width, ellipsis), width)
	}
	remain := width - rw
	if remain > 0 {
		remain--
	}
	if displayWidth(left) > remain {
		left = truncateDisplay(left, remain, ellipsis)
	}
	gap := width - displayWidth(left) - rw
	if gap < 1 {
		gap = 1
	}
	line := left + strings.Repeat(" ", gap) + right
	return padDisplay(line, width)
}

func conversationTitle(name, key string, labeled, narrow, ascii bool, width int, verify string) string {
	ellipsis := ellipsisGlyph(ascii)
	name = sanitizeDisplay(name)
	left := " " + name
	if labeled && !narrow && key != "" {
		left += " (" + shortKeyMode(key, ascii) + ")"
	}
	if displayWidth(left)+1+displayWidth(verify) > width && labeled && !narrow {
		left = " " + name
	}
	return layoutHeaderLine(left, verify, width, ellipsis)
}

func pendingForMembers(pending []pendingPin, members []string, self string) []pendingPin {
	var out []pendingPin
	seen := map[string]struct{}{}
	for _, key := range otherMembers(members, self) {
		p, ok := pendingForKey(pending, key)
		if !ok {
			continue
		}
		if _, dup := seen[p.ref]; dup {
			continue
		}
		seen[p.ref] = struct{}{}
		out = append(out, p)
	}
	return out
}

func blockedDisplayNames(snap deskSnapshot, pending []pendingPin) []string {
	names := make([]string, 0, len(pending))
	for _, p := range pending {
		key := p.oldKey
		if key == "" {
			key = p.ref
		}
		name := snapshotLabel(snap.labels, key, "")
		if name == "" {
			name = shortKeyMode(key, false)
		}
		names = append(names, sanitizeDisplay(name))
	}
	return names
}

func sendBlockedToast(names []string, ascii bool) string {
	dash := "—"
	if ascii {
		dash = "-"
	}
	if len(names) == 0 {
		return "not sent " + dash + " key changed; F2 details"
	}
	if len(names) == 1 {
		return "not sent " + dash + " key changed for " + names[0] + "; F2 details"
	}
	joined := strings.Join(names, ", ")
	text := "not sent " + dash + " key changed for " + joined + "; F2 details"
	if displayWidth(text) > 72 {
		return "not sent " + dash + " " + itoa(len(names)) + " key changes; F2 details"
	}
	return text
}

func keyChangeWarningLines(pending []pendingPin, snap deskSnapshot, width int, narrow, ascii bool) []string {
	if len(pending) == 0 {
		return nil
	}
	dash := "—"
	if ascii {
		dash = "-"
	}
	ellipsis := ellipsisGlyph(ascii)
	if narrow || width < 44 {
		if len(pending) > 1 {
			return []string{
				padDisplay(" ! KEY CHANGED "+dash+" "+itoa(len(pending))+" peers", width),
				padDisplay("   F2 details", width),
			}
		}
		return []string{
			padDisplay(" ! KEY CHANGED "+dash+" refused", width),
			padDisplay("   F2 details", width),
		}
	}
	first := pending[0]
	head := " ! KEY CHANGED " + dash + " new key refused"
	if len(pending) > 1 {
		head = " ! KEY CHANGED " + dash + " " + itoa(len(pending)) + " peers; new keys refused"
	}
	pinned := shortKeyMode(first.oldKey, ascii)
	presented := shortKeyMode(first.newKey, ascii)
	trust := "   trust " + first.ref + " accepts the new key as unverified"
	if displayWidth(trust) > width || session.ValidPublic(first.ref) {
		trust = "   F2 details for the trust command"
	}
	return []string{
		padDisplay(truncateDisplay(head, width, ellipsis), width),
		padDisplay("   pinned    "+pinned, width),
		padDisplay("   presented "+presented, width),
		padDisplay("   F2 details: compare full keys out of band", width),
		padDisplay(truncateDisplay(trust, width, ellipsis), width),
	}
}

func fallbackWarnLine(narrow, ascii bool, width int) string {
	dash := "—"
	if ascii {
		dash = "-"
	}
	if narrow {
		return padDisplay(" ! Classical fallback", width)
	}
	return padDisplay(" ! Classical fallback "+dash+" this session did not use ML-KEM-1024", width)
}

func identityMismatchLines(narrow bool, width int) []string {
	if narrow || width < 44 {
		return []string{padDisplay(" ! IDENTITY MISMATCH", width)}
	}
	return []string{padDisplay(" ! IDENTITY MISMATCH — remote lookup refused", width)}
}

func keyChangeStatus(n int) string {
	if n <= 0 {
		return ""
	}
	if n == 1 {
		return "! 1 key change"
	}
	return "! " + itoa(n) + " key changes"
}
