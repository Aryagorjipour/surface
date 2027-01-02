package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func startWSListen(t *testing.T) *app {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	a := &app{
		listenAddr: mustAddr(t, addr),
		logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		ctx:        ctx,
		cancel:     cancel,
		maxChats:   4,
	}
	a.initRegistry()
	go a.serveWS()
	waitPathListen(t, addr)
	return a
}

func TestWSSlowHeaderClosedByReadHeaderTimeout(t *testing.T) {
	a := startWSListen(t)
	conn, err := net.DialTimeout("tcp", a.listenAddr.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	buf := make([]byte, 16)
	_, err = conn.Read(buf)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("slow header connection stayed open")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("slow header still open after %s: %v", elapsed, err)
	}
	if elapsed > 7*time.Second {
		t.Fatalf("slow header closed too late: %s", elapsed)
	}
}

func TestWSChatSurvivesReadHeaderTimeout(t *testing.T) {
	base, handlers := startPathConnector(t)
	punchAddr, _ := startPathPunch(t, handlers)
	const token = "dev"
	dialer, listener := startPathPair(t, base, token, "ws-to-alice", "ws-to-bob", punchAddr, "", punchAddr, "")
	go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
	acceptPath(t, base, token, listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 2*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 2*time.Second)
	assertPathConnected(t, dialer.buf, listener.buf)

	time.Sleep(6 * time.Second)

	stdout := exchangePath(t, dialer.app, listener.app)
	if !strings.Contains(stdout, "peer: surface-round-trip") {
		t.Fatalf("chat after timeout window stdout %q", stdout)
	}
}

func TestWSUpgradeSurvivesReadHeaderTimeout(t *testing.T) {
	a := startWSListen(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws://"+a.listenAddr.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.CloseNow() }()

	time.Sleep(6 * time.Second)

	writeCtx, writeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer writeCancel()
	if err := conn.Write(writeCtx, websocket.MessageBinary, []byte("still-open")); err != nil {
		t.Fatalf("websocket closed during idle window: %v", err)
	}
}
