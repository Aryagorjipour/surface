package shared

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestTraceEndpointHostPortRefused(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, err := InitOTEL(context.Background(), "test", logger, "127.0.0.1:18888")
	if err == nil {
		t.Fatal("host:port endpoint was accepted")
	}
	msg := err.Error()
	if !strings.Contains(msg, "--trace-endpoint") && !strings.Contains(msg, "OTEL_EXPORTER_OTLP_ENDPOINT") {
		t.Fatalf("error %q does not name the flag or env var", msg)
	}
}

func TestTraceEndpointHTTPAccepted(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	shutdown, err := InitOTEL(context.Background(), "test", logger, "http://127.0.0.1:18888")
	if err != nil {
		t.Fatal(err)
	}
	if shutdown == nil {
		t.Fatal("missing shutdown")
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}
