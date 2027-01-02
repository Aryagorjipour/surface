package main

import (
	"strings"

	"github.com/rivo/uniseg"
)

func graphemes(text string) []string {
	if text == "" {
		return nil
	}
	var out []string
	g := uniseg.NewGraphemes(text)
	for g.Next() {
		out = append(out, g.Str())
	}
	return out
}

func graphemeCount(text string) int {
	return uniseg.GraphemeClusterCount(text)
}

func sliceGraphemes(text string, start, end int) string {
	gs := graphemes(text)
	if start < 0 {
		start = 0
	}
	if end > len(gs) {
		end = len(gs)
	}
	if start >= end {
		return ""
	}
	return strings.Join(gs[start:end], "")
}

func wrapText(text string, width int) []string {
	if width < 1 {
		width = 1
	}
	if text == "" {
		return []string{""}
	}
	words := strings.Split(text, " ")
	var lines []string
	cur := ""
	curW := 0
	flush := func() {
		lines = append(lines, cur)
		cur = ""
		curW = 0
	}
	for _, word := range words {
		if word == "" {
			if curW > 0 && curW < width {
				cur += " "
				curW++
			}
			continue
		}
		ww := displayWidth(word)
		if ww > width {
			if curW > 0 {
				flush()
			}
			parts := hardWrap(word, width)
			for i, part := range parts {
				if i+1 == len(parts) {
					cur = part
					curW = displayWidth(part)
					continue
				}
				lines = append(lines, part)
			}
			continue
		}
		extra := ww
		if curW > 0 {
			extra++
		}
		if curW > 0 && curW+extra > width {
			flush()
		}
		if curW > 0 {
			cur += " "
			curW++
		}
		cur += word
		curW += ww
	}
	if curW > 0 || len(lines) == 0 {
		lines = append(lines, cur)
	}
	return lines
}

func continuationIndent(role, prefix string, width int) int {
	indent := 0
	switch role {
	case "you":
		indent = 6
	case "peer":
		indent = 7
	default:
		if prefix != "" {
			indent = displayWidth(prefix)
			if indent > 12 {
				indent = 4
			}
		}
	}
	if width-indent < 8 {
		indent = 2
	}
	if indent >= width {
		indent = 0
	}
	return indent
}

func wrapChatLines(lines []string, width int) []chatCell {
	out := make([]chatCell, 0, len(lines))
	for _, line := range lines {
		line = sanitizeDisplay(line)
		role := chatRole(line)
		prefix := chatPrefix(line)
		parts := wrapText(line, width)
		indent := continuationIndent(role, prefix, width)
		for i, part := range parts {
			if i > 0 && indent > 0 {
				remain := width - indent
				if remain < 1 {
					remain = 1
				}
				rewrapped := wrapText(strings.TrimLeft(part, " "), remain)
				for _, piece := range rewrapped {
					out = append(out, chatCell{text: strings.Repeat(" ", indent) + piece, role: role})
				}
				continue
			}
			out = append(out, chatCell{text: part, role: role})
		}
	}
	return out
}

func chatPrefix(line string) string {
	trimmed := strings.TrimSpace(line)
	if i := strings.Index(trimmed, ": "); i >= 0 {
		return " " + trimmed[:i+2]
	}
	if strings.HasSuffix(trimmed, ":") {
		return " " + trimmed + " "
	}
	return ""
}

func chatRole(line string) string {
	trimmed := strings.TrimSpace(line)
	switch {
	case strings.HasPrefix(trimmed, "you:"):
		return "you"
	case strings.HasPrefix(trimmed, "peer:"):
		return "peer"
	case strings.Contains(trimmed, ": "):
		return "peer"
	default:
		return ""
	}
}
