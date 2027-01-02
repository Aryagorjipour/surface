package main

import (
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestLineModeSanitizesInboundEscapes(t *testing.T) {
	a := &app{}
	out := captureStdout(t, func() {
		a.handleConvEvent(ConvEvent{Kind: EvPeerLine, Text: "hello \x1b[31mred"})
	})
	if strings.Contains(out, "\x1b") {
		t.Fatalf("line mode printed ESC in %q", out)
	}
	if !strings.Contains(out, "hello") || !strings.Contains(out, "red") {
		t.Fatalf("sanitized line missing text %q", out)
	}
}

func TestSurfaceRefusesTraceHostPort(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	err := run([]string{"http://127.0.0.1:1", "alice", "127.0.0.1:0"}, func(k string) (string, bool) {
		if k == "OTEL_EXPORTER_OTLP_ENDPOINT" {
			return "127.0.0.1:18888", true
		}
		return "", false
	}, logger, strings.NewReader(""))
	if err == nil {
		t.Fatal("host:port trace endpoint was accepted")
	}
	msg := err.Error()
	if !strings.Contains(msg, "OTEL_EXPORTER_OTLP_ENDPOINT") && !strings.Contains(msg, "--trace-endpoint") {
		t.Fatalf("error %q does not name the flag or env var", msg)
	}
}
