package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/internal/transportadapters"
	"github.com/Aryagorjipour/surface/pkg/conv"
	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
	"github.com/coder/websocket"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestWebsocketAcceptSpan(t *testing.T) {
	rec := installSurfaceSpans(t)
	const (
		caller = "canary-peer-key"
		target = "target"
		addr   = "203.0.113.10:9001"
	)
	raw, text := testHandshake(t)
	ctx := context.Background()

	recProvider := otel.GetTracerProvider()
	g := conv.NewGate(recProvider)
	g.Remember("req-ok", caller, target, "caller-id", "target-id", raw)
	client, server := wsPair(t)
	errCh := make(chan error, 1)
	readySpans := make(chan int, 1)
	out := captureStdout(t, func() {
		go func() {
			_, err := g.Take(ctx, server, time.Now(), time.Time{}, func(*session.Session) {
				readySpans <- len(rec.Ended())
				fmt.Println(connectedPrompt(false))
			})
			errCh <- err
		}()
		dialer, err := g.DialAdmitted(ctx, client, "req-ok", caller, target, "caller-id", "target-id", raw)
		if err != nil {
			t.Errorf("dial %v", err)
			return
		}
		if err := <-errCh; err != nil {
			t.Error(err)
		}
		select {
		case n := <-readySpans:
			if n != 1 {
				t.Errorf("span count at the connected line: %d", n)
			}
		default:
			t.Error("connected line ran before the span ended")
		}
		if _, err := session.Seal(dialer, "surface-round-trip", 0); err != nil {
			t.Error(err)
		}
	})
	if !exactLine(out, connectedPrompt(false)) {
		t.Fatalf("listener prompt missing from %q", out)
	}
	if exactLine(out, connectedPrompt(true)) {
		t.Fatalf("dialer prompt printed by the listener path %q", out)
	}
	if len(rec.Ended()) != 1 {
		t.Fatalf("completed handshake spans %d", len(rec.Ended()))
	}
	assertWebsocketSpan(t, rec.Ended()[0], "accepted")
	assertSpanClean(t, rec.Ended()[0], raw, text, caller, addr)

	bad, _ := testHandshake(t)
	g.Remember("req-bad", caller, target, "caller-id", "target-id", bad)
	client, server = wsPair(t)
	refusedOut := captureStdout(t, func() {
		errCh = make(chan error, 1)
		go func() {
			_, err := g.Take(ctx, server, time.Now(), time.Time{}, func(*session.Session) {
				fmt.Println(connectedPrompt(false))
				fmt.Println(connectedPrompt(true))
			})
			errCh <- err
		}()
		_, _ = g.DialAdmitted(ctx, client, "req-bad", caller, target, "caller-id", "target-id", raw)
		<-errCh
	})
	if exactLine(refusedOut, connectedPrompt(true)) || exactLine(refusedOut, connectedPrompt(false)) {
		t.Fatalf("refused handshake printed %q", refusedOut)
	}
	if len(rec.Ended()) != 2 {
		t.Fatalf("spans after refusal %d", len(rec.Ended()))
	}
	assertWebsocketSpan(t, rec.Ended()[1], "refused")
	assertSpanClean(t, rec.Ended()[1], raw, text, caller, addr)

	client, server = wsPair(t)
	var zero session.HandshakeKey
	missing, _, err := session.Offer("req-miss", caller, target, "caller-id", "target-id", zero)
	if err != nil {
		t.Fatal(err)
	}
	missCh := make(chan error, 1)
	go func(conn transport.Transport) {
		_, err := g.Take(ctx, conn, time.Now(), time.Time{}, func(*session.Session) {
			fmt.Println(connectedPrompt(false))
		})
		missCh <- err
	}(server)
	if err := client.Write(ctx, missing); err != nil {
		t.Fatal(err)
	}
	_, _ = client.Read(ctx)
	select {
	case missErr := <-missCh:
		if missErr == nil {
			t.Fatal("missing proof was accepted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing proof hung")
	}
	if len(rec.Ended()) != 3 {
		t.Fatalf("spans after missing proof %d", len(rec.Ended()))
	}
	assertWebsocketSpan(t, rec.Ended()[2], "refused")

	g.Remember("req-later", caller, target, "caller-id", "target-id", raw)
	client, server = wsPair(t)
	later := make(chan error, 1)
	go func() {
		_, err := g.Take(ctx, server, time.Now(), time.Time{}, func(*session.Session) {})
		later <- err
	}()
	if _, err := g.DialAdmitted(ctx, client, "req-later", caller, target, "caller-id", "target-id", raw); err != nil {
		t.Fatal(err)
	}
	if err := <-later; err != nil {
		t.Fatal(err)
	}
	if len(rec.Ended()) != 4 {
		t.Fatalf("later handshake spans %d", len(rec.Ended()))
	}
	assertWebsocketSpan(t, rec.Ended()[3], "accepted")
}

func exactLine(out, want string) bool {
	for _, line := range strings.Split(out, "\n") {
		if line == want {
			return true
		}
	}
	return false
}

func installSurfaceSpans(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	prev := otel.GetTracerProvider()
	rec := tracetest.NewSpanRecorder()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec)))
	t.Cleanup(func() { otel.SetTracerProvider(prev) })
	return rec
}

func assertWebsocketSpan(t *testing.T, sp sdktrace.ReadOnlySpan, status string) {
	t.Helper()
	if sp.Name() != "websocket accept" {
		t.Fatalf("span name %q", sp.Name())
	}
	attrs := sp.Attributes()
	if len(attrs) != 2 {
		t.Fatalf("attributes %#v", attrs)
	}
	var endpoint, got string
	for _, attr := range attrs {
		switch string(attr.Key) {
		case "endpoint":
			if attr.Value.Type() != attribute.STRING {
				t.Fatalf("endpoint type %s", attr.Value.Type())
			}
			endpoint = attr.Value.AsString()
		case "status":
			if attr.Value.Type() != attribute.STRING {
				t.Fatalf("status type %s", attr.Value.Type())
			}
			got = attr.Value.AsString()
		default:
			t.Fatalf("unexpected attribute %s", attr.Key)
		}
	}
	if endpoint != "websocket accept" || got != status {
		t.Fatalf("endpoint %q status %q", endpoint, got)
	}
}

func assertSpanClean(t *testing.T, sp sdktrace.ReadOnlySpan, proof session.HandshakeKey, proofText, key, addr string) {
	t.Helper()
	text := sp.Name()
	for _, attr := range sp.Attributes() {
		text += " " + string(attr.Key) + "=" + attr.Value.String()
	}
	for _, secret := range []string{string(proof[:]), proofText, key, addr, "surface-round-trip"} {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatalf("span included private text")
		}
	}
}

func TestAdmitPrintsConnectedLines(t *testing.T) {
	if connectedPrompt(true) != "connected — type messages (/quit to leave)" {
		t.Fatalf("dialer prompt %q", connectedPrompt(true))
	}
	if connectedPrompt(false) != ">>> peer connected — type messages (/quit to leave)" {
		t.Fatalf("listener prompt %q", connectedPrompt(false))
	}

	raw, _ := testHandshake(t)
	const (
		id     = "req-1"
		caller = "caller"
		target = "target"
	)
	g := conv.NewGate(nil)
	client, server := wsPair(t)
	ctx := context.Background()
	var ready *session.Session
	out := captureStdout(t, func() {
		errCh := make(chan error, 1)
		go func() {
			errCh <- g.AcceptAdmitted(ctx, server, id, caller, target, "caller-id", "target-id", raw, func(s *session.Session) {
				ready = s
				_ = connectedPrompt(false)
			})
		}()
		dialer, err := g.DialAdmitted(ctx, client, id, caller, target, "caller-id", "target-id", raw)
		if err != nil {
			t.Error(err)
		}
		if err := <-errCh; err != nil {
			t.Error(err)
		}
		if dialer == nil || ready == nil {
			t.Fatal("missing session")
		}
		frame, err := session.Seal(dialer, "surface-round-trip", 0)
		if err != nil {
			t.Error(err)
		}
		plain, display, err := session.Open(ready, frame)
		if err != nil || !display || plain != "surface-round-trip" {
			t.Errorf("usable %q %v %v", plain, display, err)
		}
	})
	if strings.Contains(out, connectedPrompt(true)) || strings.Contains(out, connectedPrompt(false)) {
		t.Fatalf("admit printed %q", out)
	}

	bad, _ := testHandshake(t)
	client, server = wsPair(t)
	called := false
	errCh := make(chan error, 1)
	go func() {
		errCh <- g.AcceptAdmitted(ctx, server, id, caller, target, "caller-id", "target-id", bad, func(*session.Session) {
			called = true
		})
	}()
	_, err := g.DialAdmitted(ctx, client, id, caller, target, "caller-id", "target-id", raw)
	if err == nil {
		t.Fatal("wrong proof dialed")
	}
	if strings.Contains(err.Error(), connectedPrompt(true)) || strings.Contains(err.Error(), connectedPrompt(false)) {
		t.Fatalf("error text %q", err.Error())
	}
	got := <-errCh
	if got == nil || called {
		t.Fatalf("listener err %v called %v", got, called)
	}
	if strings.Contains(got.Error(), connectedPrompt(true)) || strings.Contains(got.Error(), connectedPrompt(false)) {
		t.Fatalf("listener error text %q", got.Error())
	}

	client, server = wsPair(t)
	errCh = make(chan error, 1)
	go func() {
		errCh <- g.AcceptAdmitted(ctx, server, id, caller, target, "caller-id", "target-id", raw, func(*session.Session) {})
	}()
	_, dialErr := g.DialAdmitted(ctx, client, id, caller, target, "caller-id", "target-id", raw)
	if err := <-errCh; err == nil && dialErr == nil {
		t.Fatal("second admit succeeded")
	}
	if g.Session(id) == nil || session.Finished(g.Session(id)) {
		t.Fatal("first session was cleared")
	}
}

func TestChatResumeSkipsPrompt(t *testing.T) {
	raw, _ := testHandshake(t)
	const (
		id     = "req-9"
		caller = "caller"
		target = "target"
	)
	g := conv.NewGate(nil)
	g.Remember(id, caller, target, "caller-id", "target-id", raw)
	client, server := wsPair(t)
	ctx := context.Background()
	readyN := 0
	errCh := make(chan error, 1)
	go func() {
		_, err := g.Take(ctx, server, time.Time{}, time.Time{}, func(*session.Session) {
			readyN++
		})
		errCh <- err
	}()
	dialer, err := g.DialAdmitted(ctx, client, id, caller, target, "caller-id", "target-id", raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if readyN != 1 {
		t.Fatalf("ready %d", readyN)
	}
	_ = client.Close()
	_ = server.Close()

	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	deadline := now.Add(time.Second)
	client, server = wsPair(t)
	listenSess := g.Session(id)
	errCh = make(chan error, 1)
	disp := make(chan string, 1)
	go func() {
		_, err := g.Take(ctx, server, now, deadline, func(*session.Session) {
			readyN++
		})
		errCh <- err
		if err != nil {
			return
		}
		data, err := server.Read(ctx)
		if err != nil {
			errCh <- err
			return
		}
		plain, display, err := session.Open(listenSess, data)
		if err != nil || !display {
			disp <- ""
			return
		}
		disp <- plain
	}()
	if err := conv.PushResume(ctx, client, dialer, now, deadline, []string{"queued-line"}); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	select {
	case plain := <-disp:
		if plain != "queued-line" {
			t.Fatalf("displayed %q", plain)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued line was not displayed")
	}
	if readyN != 1 {
		t.Fatalf("ready called again: %d", readyN)
	}
}

func TestHandshakeRefusesUnreadableRequest(t *testing.T) {
	raw, _ := testHandshake(t)
	const (
		id     = "req-stale"
		caller = "caller"
		target = "target"
	)
	ctx := context.Background()
	g := conv.NewGate(nil)
	checked := false
	g.SetReadable(func(got string) bool {
		checked = true
		return false
	})
	g.Remember(id, caller, target, "caller-id", "target-id", raw)
	client, server := wsPair(t)
	ready := false
	errCh := make(chan error, 1)
	go func() {
		_, err := g.Take(ctx, server, time.Time{}, time.Time{}, func(*session.Session) {
			ready = true
		})
		errCh <- err
	}()
	_, dialErr := g.DialAdmitted(ctx, client, id, caller, target, "caller-id", "target-id", raw)
	if dialErr == nil {
		t.Fatal("expired request completed the handshake")
	}
	if err := <-errCh; err == nil || ready || !checked {
		t.Fatalf("listener err %v ready %v checked %v", err, ready, checked)
	}
	if g.Session(id) != nil {
		t.Fatal("expired request spent the proof")
	}
	if strings.Contains(dialErr.Error(), "connected —") {
		t.Fatalf("error text %q", dialErr.Error())
	}

	g = conv.NewGate(nil)
	g.SetReadable(func(string) bool { return true })
	g.Remember(id, caller, target, "caller-id", "target-id", raw)
	client, server = wsPair(t)
	errCh = make(chan error, 1)
	go func() {
		_, err := g.Take(ctx, server, time.Time{}, time.Time{}, func(*session.Session) {})
		errCh <- err
	}()
	if _, err := g.DialAdmitted(ctx, client, id, caller, target, "caller-id", "target-id", raw); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil || g.Session(id) == nil {
		t.Fatalf("readable handshake %v", err)
	}

	revived := conv.NewGate(nil)
	revived.SetReadable(func(string) bool {
		t.Error("restarted listener consulted the connector")
		return true
	})
	client, server = wsPair(t)
	errCh = make(chan error, 1)
	go func() {
		_, err := revived.Take(ctx, server, time.Time{}, time.Time{}, func(*session.Session) {})
		errCh <- err
	}()
	if _, err := revived.DialAdmitted(ctx, client, id, caller, target, "caller-id", "target-id", raw); err == nil {
		t.Fatal("restarted listener admitted the old proof")
	}
	if err := <-errCh; err == nil || revived.Session(id) != nil {
		t.Fatalf("restart err %v session %v", err, revived.Session(id))
	}
}

func admittedPair(t *testing.T) (*session.Session, *session.Session) {
	t.Helper()
	dialer, listener, client, server := handshakePair(t, "req-open")
	_ = client.Close()
	_ = server.Close()
	return dialer, listener
}

func handshakePair(t *testing.T, id string) (*session.Session, *session.Session, transport.Transport, transport.Transport) {
	t.Helper()
	raw, _ := testHandshake(t)
	const (
		caller = "caller"
		target = "target"
	)
	g := conv.NewGate(nil)
	g.Remember(id, caller, target, "caller-id", "target-id", raw)
	client, server := wsPair(t)
	ctx := context.Background()
	errCh := make(chan error, 1)
	go func() {
		_, err := g.Take(ctx, server, time.Time{}, time.Time{}, func(*session.Session) {})
		errCh <- err
	}()
	dialer, err := g.DialAdmitted(ctx, client, id, caller, target, "caller-id", "target-id", raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	listener := g.Session(id)
	if dialer == nil || listener == nil {
		t.Fatal("missing session")
	}
	return dialer, listener, client, server
}

func wsPair(t *testing.T) (transport.Transport, transport.Transport) {
	t.Helper()
	got := make(chan *websocket.Conn, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		got <- c
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	client, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(websocket.StatusNormalClosure, "") })
	var server *websocket.Conn
	select {
	case server = <-got:
	case <-ctx.Done():
		t.Fatal("server accept")
	}
	t.Cleanup(func() { _ = server.Close(websocket.StatusNormalClosure, "") })
	return transportadapters.WrapWebSocket(client), transportadapters.WrapWebSocket(server)
}

func testHandshake(t *testing.T) (session.HandshakeKey, string) {
	t.Helper()
	key, err := session.NewHandshakeKey()
	if err != nil {
		t.Fatal(err)
	}
	return key, base64.StdEncoding.EncodeToString(key[:])
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	fn()
	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}
