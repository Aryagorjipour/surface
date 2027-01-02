package main

import "strings"

type deskLine struct {
	text    string
	command bool
	literal bool
	help    bool
	details bool
	lobby   bool
	unknown bool
}

func parseDeskLine(line string) deskLine {
	raw := strings.TrimSpace(line)
	if raw == "" {
		return deskLine{}
	}
	if strings.HasPrefix(raw, "::") {
		return deskLine{text: raw[1:], literal: true}
	}
	if strings.HasPrefix(raw, ":") {
		return parseDeskCommand(strings.TrimSpace(raw[1:]))
	}
	if strings.HasPrefix(raw, "/") {
		body := strings.TrimSpace(raw[1:])
		if body == "help" {
			return deskLine{text: "help", command: true, help: true}
		}
		if body == "details" {
			return deskLine{text: "details", command: true, details: true}
		}
		if body == "lobby" {
			return deskLine{text: "/lobby", command: true, lobby: true}
		}
		if _, ok := parseChatCommand("/" + body); ok {
			return deskLine{text: "/" + body, command: true}
		}
		return parseDeskCommand(body)
	}
	if raw == "help" {
		return deskLine{text: "help", command: true, help: true}
	}
	if _, _, lobby := parseLobbyVerb(raw); lobby {
		return deskLine{text: raw, command: true}
	}
	if _, ok := parseChatCommand(raw); ok {
		return deskLine{text: raw, command: true}
	}
	if _, _, mailbox := parseMailboxVerb(raw); mailbox {
		return deskLine{text: raw, command: true}
	}
	return deskLine{text: raw}
}

func parseDeskCommand(body string) deskLine {
	if body == "" {
		return deskLine{unknown: true, command: true}
	}
	if body == "help" {
		return deskLine{text: "help", command: true, help: true}
	}
	if body == "details" {
		return deskLine{text: "details", command: true, details: true}
	}
	if body == "lobby" {
		return deskLine{text: "/lobby", command: true, lobby: true}
	}
	if _, _, lobby := parseLobbyVerb(body); lobby {
		return deskLine{text: body, command: true}
	}
	if _, ok := parseChatCommand(body); ok {
		return deskLine{text: body, command: true}
	}
	if strings.HasPrefix(body, "/") {
		if _, ok := parseChatCommand(body); ok {
			return deskLine{text: body, command: true}
		}
	}
	if _, _, mailbox := parseMailboxVerb(body); mailbox {
		return deskLine{text: body, command: true}
	}
	return deskLine{text: body, command: true, unknown: true}
}

func composeIsCommand(line string) bool {
	parsed := parseDeskLine(line)
	return parsed.command || parsed.help || parsed.details || parsed.lobby
}
