package main

func helpLines(ascii bool) []string {
	cursor := "▸"
	open := "•"
	bcast := "→"
	ok := "✓"
	if ascii {
		cursor = ">"
		open = "*"
		bcast = "~"
		ok = "[v]"
	}
	_ = cursor
	_ = open
	return []string{
		"Navigation",
		"Tab / Shift+Tab  next / previous pane",
		"j/k, Up/Down     move selection or scroll",
		"Enter            open selected item",
		"l                focus compose",
		": or /           enter a command",
		"i / F2           open details",
		"? / F1           open or close help",
		"s                sync selected channel",
		"a / r            accept / reject selected request",
		"[ / ]            previous / next list section",
		"g / G            top / bottom of transcript",
		"PgUp / PgDn      scroll transcript by a page",
		"q                quit from Lobby; otherwise hint",
		"Ctrl+C           quit surface",
		"Ctrl+Z           suspend (Unix)",
		"",
		"Compose",
		"Enter            send message or run command",
		"Esc              leave compose; keep draft",
		"Ctrl+U           clear compose",
		"Left / Right     move cursor",
		"Backspace        delete previous character",
		"?                insert a question mark",
		"",
		"Peers and identity",
		"lookup <key>",
		"connect <key>",
		"accept <id>",
		"reject <id>",
		"fingerprint [key]",
		"safety <key>",
		"verify <key>",
		"unverify <key>",
		"start <key> <text>",
		"label <name> <key>",
		"trust <name>",
		"",
		"Channels",
		"channel keypackage",
		"channel create group|broadcast <id> [label]",
		"channel list",
		"channel info <id>",
		"channel invite <id> <key>",
		"channel sync [id]",
		"channel send <id> <text>",
		"channel read <id>",
		"channel remove <id> <key>",
		"channel promote <id> <key>",
		"channel demote <id> <key>",
		"",
		"Views and session",
		"/lobby",
		"/chats",
		"/focus <id>",
		"/quit            leave live chat or return to Lobby",
		"/help",
		"/details",
		"/limit",
		"/audit",
		"quit",
		"",
		"Badges",
		"PQ  PQXDH: hybrid X25519 + ML-KEM-1024 start; classical Double Ratchet",
		"v3  wire-v3: hybrid X25519 + ML-KEM-1024 live",
		"v2  wire-v2: classical X25519 live fallback",
		"ML  MLS-classical: RFC 9420 Suite 1, classical",
		"X3  X3DH: classical fallback, explicitly allowed",
		"--  no session or crypto mode unknown",
		ok + "   verified safety number",
		"?   unverified (trust on first use)",
		"!   key changed; new key refused",
		"#   group channel",
		bcast + "   one-way broadcast channel",
		"+   pairwise group over live 1:1 sessions (up to 32 members)",
		"--live-pq-only / SURFACE_LIVE_PQ_ONLY refuse classical wire-v2",
		"",
		"Local labels are display-only. The X25519 public key is the identity.",
		"Internal reviews only; no external cryptographic audit yet.",
		"Connectors and relays can still observe metadata.",
	}
}

func helpTwoColumn() []string {
	return []string{
		"Navigation                          Compose",
		"Tab / Shift+Tab  change pane        Enter      send message or command",
		"j/k or Up/Down   move or scroll     F1         open help",
		"Enter            open selection     Esc        leave; keep draft",
		": or /           enter command      Ctrl+U     clear compose",
		"i / F2           identity details   ?          type a question mark",
		"",
		"Peers and identity",
		"connect <key>       start <key> <text>       label <name> <key>",
		"safety <key>        verify <key>             trust <name>",
		"",
		"Channels",
		"channel create group|broadcast <id> [label]  channel sync [id]",
		"channel keypackage  channel list             channel info <id>",
		"",
		"Badges",
		"PQ = PQXDH start   v3 = wire-v3 hybrid   v2 = wire-v2 classical   ML = MLS classical",
	}
}

func helpContent(width int, ascii bool) []string {
	if width >= 70 {
		rest := helpLines(ascii)
		start := 0
		for i, line := range rest {
			if line == "Peers and identity" {
				start = i
				break
			}
		}
		out := helpTwoColumn()
		out = append(out, "")
		out = append(out, rest[start:]...)
		return out
	}
	return helpLines(ascii)
}

func cliHelpText(ascii bool) string {
	lines := helpLines(ascii)
	out := ""
	for i, line := range lines {
		if i > 0 {
			out += "\n"
		}
		out += line
	}
	return out
}
