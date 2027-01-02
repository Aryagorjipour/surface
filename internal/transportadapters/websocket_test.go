package transportadapters

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func shortenWSTimings(t *testing.T, ping, pong, write time.Duration) {
	t.Helper()
	prevPing, prevPong, prevWrite := testPingInterval.Load(), testPongBudget.Load(), testWriteBudget.Load()
	if ping > 0 {
		testPingInterval.Store(int64(ping))
	}
	if pong > 0 {
		testPongBudget.Store(int64(pong))
	}
	if write > 0 {
		testWriteBudget.Store(int64(write))
	}
	t.Cleanup(func() {
		testPingInterval.Store(prevPing)
		testPongBudget.Store(prevPong)
		testWriteBudget.Store(prevWrite)
	})
}

func TestWSProductionBudgets(t *testing.T) {
	if wsPingInterval != 30*time.Second {
		t.Fatalf("ping interval %s", wsPingInterval)
	}
	if wsPongBudget != 10*time.Second {
		t.Fatalf("pong budget %s", wsPongBudget)
	}
	if wsWriteBudget != 10*time.Second {
		t.Fatalf("write budget %s", wsWriteBudget)
	}
}

func TestWSPartialFrameStallerClosedByKeepalive(t *testing.T) {
	shortenWSTimings(t, 80*time.Millisecond, 40*time.Millisecond, 0)
	server, raw := rawWSPair(t)
	defer func() { _ = server.Close() }()
	defer func() { _ = raw.Close() }()

	readErr := make(chan error, 1)
	go func() {
		_, err := server.Read(context.Background())
		readErr <- err
	}()

	if err := writePartialBinaryFrame(raw, 32); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	select {
	case err := <-readErr:
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("partial-frame stall delivered a frame")
		}
		if elapsed > 800*time.Millisecond {
			t.Fatalf("partial-frame stall closed too late: %s", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("partial-frame stall stayed open")
	}
}

func TestWSWriteReturnsWhenPeerStopsReading(t *testing.T) {
	shortenWSTimings(t, 0, 0, 150*time.Millisecond)
	server, client := wsAdapterPair(t)
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()

	done := make(chan error, 1)
	go func() {
		payload := make([]byte, 64*1024)
		var err error
		for i := 0; i < 256; i++ {
			err = server.Write(context.Background(), payload)
			if err != nil {
				break
			}
		}
		done <- err
	}()

	start := time.Now()
	select {
	case err := <-done:
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("write succeeded after the peer stopped reading")
		}
		if elapsed > time.Second {
			t.Fatalf("write returned too late: %s", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("write blocked after the peer stopped reading")
	}
}

func TestWSIdleReaderSurvivesKeepalive(t *testing.T) {
	shortenWSTimings(t, 40*time.Millisecond, 40*time.Millisecond, 0)
	server, client := wsAdapterPair(t)
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()

	got := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go drainReads(server)
	go func() {
		msg, err := client.Read(context.Background())
		if err != nil {
			readErr <- err
			return
		}
		got <- msg
	}()

	time.Sleep(3 * pingInterval())

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Write(ctx, []byte("still-idle")); err != nil {
		t.Fatalf("idle websocket closed: %v", err)
	}
	select {
	case msg := <-got:
		if string(msg) != "still-idle" {
			t.Fatalf("idle read %q", msg)
		}
	case err := <-readErr:
		t.Fatalf("idle websocket closed: %v", err)
	case <-ctx.Done():
		t.Fatal("idle websocket did not deliver a frame")
	}
}

func TestWSUnreadPeerSurvivesKeepalive(t *testing.T) {
	shortenWSTimings(t, 40*time.Millisecond, 40*time.Millisecond, 0)
	server, client := wsAdapterPair(t)
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()

	time.Sleep(3 * pingInterval())

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Write(ctx, []byte("handoff-idle")); err != nil {
		t.Fatalf("unread websocket closed: %v", err)
	}
	got, err := client.Read(ctx)
	if err != nil || string(got) != "handoff-idle" {
		t.Fatalf("unread read %q %v", got, err)
	}
}

func TestWSReadTimeoutClosesAbandonedTransport(t *testing.T) {
	before := runtime.NumGoroutine()
	server, client := wsAdapterPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := server.Read(ctx); err == nil {
		t.Fatal("timed-out read succeeded")
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutines after read timeout: before %d after %d", before, runtime.NumGoroutine())
}

func TestWSCloseStopsKeepaliveGoroutine(t *testing.T) {
	shortenWSTimings(t, 30*time.Millisecond, 20*time.Millisecond, 0)
	before := runtime.NumGoroutine()
	server, client := wsAdapterPair(t)
	go drainReads(server)
	go drainReads(client)
	time.Sleep(50 * time.Millisecond)
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutines after close: before %d after %d", before, runtime.NumGoroutine())
}

func drainReads(link *WebSocket) {
	for {
		if _, err := link.Read(context.Background()); err != nil {
			return
		}
	}
}

func wsAdapterPair(t *testing.T) (*WebSocket, *WebSocket) {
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
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	client, _, err := websocket.Dial(ctx, "ws://"+ln.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var server *websocket.Conn
	select {
	case server = <-got:
	case <-ctx.Done():
		t.Fatal("server accept")
	}
	return WrapWebSocket(server), WrapWebSocket(client)
}

func rawWSPair(t *testing.T) (*WebSocket, net.Conn) {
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
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	raw, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeWSUpgrade(raw, ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	var server *websocket.Conn
	select {
	case server = <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("server accept")
	}
	return WrapWebSocket(server), raw
}

func writeWSUpgrade(conn net.Conn, host string) error {
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", host, base64.StdEncoding.EncodeToString(key))
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("upgrade status %d", resp.StatusCode)
	}
	return conn.SetReadDeadline(time.Time{})
}

func writePartialBinaryFrame(conn net.Conn, payloadLen int) error {
	if payloadLen < 2 || payloadLen > 125 {
		return fmt.Errorf("payload length %d", payloadLen)
	}
	mask := []byte{1, 2, 3, 4}
	header := []byte{0x82, byte(0x80 | payloadLen)}
	header = append(header, mask...)
	if _, err := conn.Write(header); err != nil {
		return err
	}
	// One masked payload byte leaves the frame incomplete.
	_, err := conn.Write([]byte{0x55})
	return err
}
