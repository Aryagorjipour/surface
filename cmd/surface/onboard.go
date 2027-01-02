package main

import "strings"

func (s screen) onboardingVisible() bool {
	return s.active.kind == viewLobby && len(s.lines) == 0
}

func wrapKeyLines(key string, width int) []string {
	if key == "" {
		return []string{"identity unavailable"}
	}
	if displayWidth(key) <= width {
		return []string{key}
	}
	return hardWrap(key, width)
}

func (s screen) onboardingLines(width int) []string {
	narrow := width < 44
	key := s.snap.ownKey
	var lines []string
	if key == "" {
		lines = append(lines, " identity unavailable")
	} else if narrow {
		lines = append(lines, " X25519: "+shortKeyMode(key, s.ascii))
		for _, part := range wrapKeyLines(key, width-1) {
			lines = append(lines, " "+part)
		}
	} else {
		lines = append(lines, " Your X25519 identity: "+shortKeyMode(key, s.ascii))
		lines = append(lines, " "+key)
	}
	conn := "Connector: connected"
	if !s.snap.connected {
		conn = "! Connector: disconnected"
	} else if !narrow && s.snap.connectorURL != "" {
		conn += sepDot(s.ascii) + s.snap.connectorURL
	}
	if s.snap.connectorURL == "" && s.snap.connected {
		conn = "Connector: connected"
	}
	if s.app == nil && s.snap.connectorURL == "" && !s.snap.connected {
		conn = "! Connector: disconnected"
	}
	lines = append(lines, " "+conn)
	if !narrow {
		lines = append(lines, "")
		lines = append(lines, " 1  Share your key or connect to a peer")
		lines = append(lines, "    connect <key>")
		lines = append(lines, " 2  Start an async PQXDH message")
		lines = append(lines, "    start <key> <text>")
		lines = append(lines, " 3  Create or join an MLS channel")
		lines = append(lines, "    channel create group <id> [label]")
		lines = append(lines, "    channel sync <id>")
		lines = append(lines, "")
	} else {
		lines = append(lines, " 1 Share key / connect peer")
		lines = append(lines, " 2 Start async PQXDH message")
		lines = append(lines, " 3 Create / join MLS channel")
	}
	lines = append(lines, " ? for help")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if displayWidth(line) > width {
			for _, part := range wrapText(strings.TrimSpace(line), width-1) {
				out = append(out, padDisplay(" "+part, width))
			}
			continue
		}
		out = append(out, padDisplay(line, width))
	}
	return out
}

func onboardingPrefill(n string) string {
	switch n {
	case "1":
		return "connect "
	case "2":
		return "start "
	case "3":
		return "channel create group "
	default:
		return ""
	}
}
