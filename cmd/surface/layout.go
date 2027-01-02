package main

import "strings"

type layoutKind uint8

const (
	layoutSplit layoutKind = iota
	layoutSingle
	layoutTooSmall
)

type geomInfo struct {
	width, height int
	leftW, rightW int
	body          int
	kind          layoutKind
	narrowHeader  bool
}

func (s screen) layout() geomInfo {
	g := geomInfo{width: s.width, height: s.height}
	if g.width < 1 {
		g.width = 1
	}
	if g.height < 1 {
		g.height = 1
	}
	if s.width < 40 || s.height < 10 {
		g.kind = layoutTooSmall
		g.body = g.height
		return g
	}
	g.body = g.height - chromeLines
	if g.body < 1 {
		g.body = 1
	}
	if g.width >= 46 && g.height >= 13 {
		g.kind = layoutSplit
		g.leftW = 22
		if g.width < 70 {
			g.leftW = 16
		}
		g.rightW = g.width - g.leftW - 1
	} else {
		g.kind = layoutSingle
		g.leftW = g.width
		g.rightW = g.width
	}
	g.narrowHeader = g.rightW < 44
	return g
}

func (s screen) geom() (width, height, leftW, rightW, body int) {
	g := s.layout()
	return g.width, g.height, g.leftW, g.rightW, g.body
}

func (s screen) tooSmall() bool {
	return s.layout().kind == layoutTooSmall
}

func tooSmallLines(width, height int) []string {
	if width < 1 {
		width = 1
	}
	if height < 1 {
		height = 1
	}
	msg := []string{
		"Terminal too small: " + itoa(width) + "x" + itoa(height),
		"Need at least 40x10.",
		"Resize to continue.",
		"q or Ctrl+C quit",
	}
	if width < 10 {
		msg = []string{"Too small"}
	}
	out := make([]string, height)
	for i := 0; i < height; i++ {
		if i < len(msg) {
			line := msg[i]
			if displayWidth(line) > width {
				line = truncateDisplay(line, width, "")
			}
			out[i] = line
			continue
		}
		out[i] = ""
	}
	return out
}

func hardWrap(text string, width int) []string {
	if width < 1 {
		width = 1
	}
	if text == "" {
		return []string{""}
	}
	var lines []string
	var cur strings.Builder
	curW := 0
	for _, g := range graphemes(text) {
		gw := displayWidth(g)
		if gw < 1 {
			gw = 1
		}
		if gw > width {
			if cur.Len() > 0 {
				lines = append(lines, cur.String())
				cur.Reset()
				curW = 0
			}
			lines = append(lines, g)
			continue
		}
		if curW+gw > width {
			lines = append(lines, cur.String())
			cur.Reset()
			curW = 0
		}
		cur.WriteString(g)
		curW += gw
	}
	if cur.Len() > 0 || len(lines) == 0 {
		lines = append(lines, cur.String())
	}
	return lines
}
