package main

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/Aryagorjipour/surface/pkg/session"
)

const (
	shortKeyHead = 6
	shortKeyTail = 4
)

func shortKey(key string) string {
	runes := []rune(key)
	if len(runes) <= shortKeyHead+shortKeyTail+1 {
		return key
	}
	return string(runes[:shortKeyHead]) + "…" + string(runes[len(runes)-shortKeyTail:])
}

func fallbackDisplay(key string) string {
	if session.ValidPublic(key) {
		return shortKey(key)
	}
	return key
}

func (a *app) labelForKey(key string) string {
	if a == nil || key == "" {
		return ""
	}
	_ = a.ensurePins()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.labels) == 0 {
		return ""
	}
	var found []string
	for label, bound := range a.labels {
		if bound == key && label != "" && label != a.myKey {
			found = append(found, label)
		}
	}
	if len(found) == 0 {
		return ""
	}
	sort.Strings(found)
	return found[0]
}

func (a *app) displayPeer(key string) string {
	if key == "" {
		return ""
	}
	if label := a.labelForKey(key); label != "" {
		return label
	}
	return fallbackDisplay(key)
}

func (s screen) displayPeer(key string) string {
	if key == "" {
		return ""
	}
	if label := snapshotLabel(s.snap.labels, key, s.myKey); label != "" {
		return label
	}
	return fallbackDisplay(key)
}

func snapshotLabel(labels map[string]string, key, myKey string) string {
	if len(labels) == 0 || key == "" {
		return ""
	}
	var found []string
	for label, bound := range labels {
		if bound == key && label != "" && label != myKey {
			found = append(found, label)
		}
	}
	if len(found) == 0 {
		return ""
	}
	sort.Strings(found)
	return found[0]
}

func displayStatusFromSnapshot(line string, labels map[string]string, myKey string) string {
	if line == "" {
		return line
	}
	fields := strings.Fields(line)
	out := line
	for _, field := range fields {
		if session.ValidPublic(field) {
			name := snapshotLabel(labels, field, myKey)
			if name == "" {
				name = fallbackDisplay(field)
			}
			out = strings.ReplaceAll(out, field, name)
		}
	}
	return out
}

func (a *app) lookupLine(p *peer) string {
	if p == nil {
		return "peer:"
	}
	key := presentedKey(p)
	short := fallbackDisplay(key)
	name := short
	if a != nil {
		name = a.displayPeer(key)
	}
	parts := []string{"peer:", name}
	if name != "" && short != "" && name != short {
		parts = append(parts, "("+short+")")
	}
	if p.State != "" {
		parts = append(parts, p.State)
	}
	if p.Address != "" {
		parts = append(parts, p.Address)
	}
	return strings.Join(parts, " ")
}

func (a *app) displayStatusLine(line string) string {
	if a == nil || line == "" {
		return line
	}
	fields := strings.Fields(line)
	out := line
	for _, field := range fields {
		if session.ValidPublic(field) {
			out = strings.ReplaceAll(out, field, a.displayPeer(field))
		}
	}
	return out
}

func sanitizePaste(text string) string {
	var b strings.Builder
	pendingSpace := false
	for _, r := range text {
		switch {
		case r == '\r':
			continue
		case r == '\n' || r == '\t' || r == ' ':
			if b.Len() > 0 {
				pendingSpace = true
			}
		case unicode.IsControl(r):
			continue
		default:
			if pendingSpace {
				b.WriteByte(' ')
				pendingSpace = false
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

type chatCell struct {
	text string
	role string
}

func inviteText(name, id string) string {
	return fmt.Sprintf("incoming request from %s id %s", name, id)
}
