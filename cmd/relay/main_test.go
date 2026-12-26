package main

import (
	"log/slog"
	"testing"
)

func TestParseConfigRequiresPublicIPAndSecret(t *testing.T) {
	_, err := parseConfig(nil, func(string) (string, bool) { return "", false })
	if err == nil {
		t.Fatal("expected missing public IP")
	}
	_, err = parseConfig(nil, func(k string) (string, bool) {
		if k == "SURFACE_RELAY_PUBLIC_IP" {
			return "127.0.0.1", true
		}
		return "", false
	})
	if err == nil {
		t.Fatal("expected missing secret")
	}
	cfg, err := parseConfig(nil, func(k string) (string, bool) {
		switch k {
		case "SURFACE_RELAY_PUBLIC_IP":
			return "127.0.0.1", true
		case "SURFACE_RELAY_SECRET":
			return "s", true
		case "SURFACE_RELAY_POLICY":
			return "open", true
		default:
			return "", false
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.policy != "open" || cfg.listen == "" {
		t.Fatalf("%+v", cfg)
	}
}

func TestHelp(t *testing.T) {
	if err := run([]string{"--help"}, func(string) (string, bool) { return "", false }, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
}
