package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/internal/session"
)

func TestRelayFrames(t *testing.T) {
	var header bytes.Buffer
	const id = "11111111-1111-1111-1111-111111111111"
	caller, target, callerKey, targetKey := relayTestKeys(t)
	token, err := deriveRelayToken(caller, targetKey, id, callerKey, targetKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRelayHeader(&header, token); err != nil {
		t.Fatal(err)
	}
	gotToken, err := readRelayHeader(bufio.NewReader(bytes.NewReader(header.Bytes())))
	if err != nil || gotToken != token {
		t.Fatalf("header %q %v", gotToken, err)
	}
	if !strings.HasPrefix(header.String(), "surface-relay-v2\n") {
		t.Fatal(header.String())
	}

	var prefix bytes.Buffer
	if err := writePrefix(&prefix, nil); err == nil {
		t.Fatal("empty frame")
	}
	if err := writePrefix(&prefix, make([]byte, maxCarrierMessage+1)); err == nil {
		t.Fatal("long frame")
	}
	if err := writePrefix(&prefix, []byte{7}); err != nil {
		t.Fatal(err)
	}
	if err := writePrefix(&prefix, make([]byte, maxCarrierMessage)); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrefix(bytes.NewReader([]byte{0, 0, 0x08, 0x01})); err == nil {
		t.Fatal("length 2049")
	}
	if _, err := readPrefix(bytes.NewReader([]byte{0, 0, 0, 0})); err == nil {
		t.Fatal("length 0")
	}

	proofRaw, err := session.NewHandshakeKey()
	if err != nil {
		t.Fatal(err)
	}
	offer, st, err := session.Offer(id, "alice", "bob", "alice-id", "bob-id", proofRaw)
	if err != nil {
		t.Fatal(err)
	}
	reply, listener, err := session.AcceptOffer(offer, id, "alice", "bob", "alice-id", "bob-id", proofRaw, false)
	if err != nil {
		t.Fatal(err)
	}
	dialer, err := session.FinishOffer(reply, st)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := session.Seal(dialer, "surface-round-trip", 0)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(frame, []byte("surface-round-trip")) {
		t.Fatal("sealed frame contains the line")
	}

	addr, copied := startSplicer(t)
	left, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = left.Close() })
	right, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = right.Close() })
	leftToken, err := deriveRelayToken(caller, targetKey, id, callerKey, targetKey)
	if err != nil {
		t.Fatal(err)
	}
	rightToken, err := deriveRelayToken(target, callerKey, id, callerKey, targetKey)
	if err != nil {
		t.Fatal(err)
	}
	if leftToken != rightToken {
		t.Fatalf("tokens %q %q", leftToken, rightToken)
	}
	if err := writeRelayHeader(left, leftToken); err != nil {
		t.Fatal(err)
	}
	if err := writeRelayHeader(right, rightToken); err != nil {
		t.Fatal(err)
	}
	if err := writePrefix(left, frame); err != nil {
		t.Fatal(err)
	}
	_ = right.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := readPrefix(bufio.NewReader(right))
	if err != nil {
		t.Fatal(err)
	}
	text, display, err := session.Open(listener, got)
	if err != nil || !display || text != "surface-round-trip" {
		t.Fatalf("open %q %v display %v", text, err, display)
	}
	if bytes.Contains(copied.Bytes(), []byte("surface-round-trip")) {
		t.Fatal("spliced bytes contain surface-round-trip")
	}

	sideA, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sideA.Close() })
	sideB, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sideB.Close() })
	link := &udpLink{conn: sideA, peer: sideB.LocalAddr().(*net.UDPAddr)}
	if _, err := sideB.WriteToUDP(make([]byte, maxCarrierMessage+1), sideA.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if _, err := sideB.WriteToUDP([]byte("ping"), sideA.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, msg, err := link.Read(ctx)
	if err != nil || string(msg) != "ping" {
		t.Fatalf("udp %q %v", msg, err)
	}
	if err := link.Write(ctx, 0, []byte("pong")); err != nil {
		t.Fatal(err)
	}
	_ = sideB.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 16)
	n, _, err := sideB.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("one datagram %q %v", buf[:n], err)
	}

	var opened int
	var cache offerCache
	replyBytes, reused, refused := cache.decide([]byte("offer-a"), func([]byte) ([]byte, error) {
		opened++
		return []byte("reply-a"), nil
	})
	if reused || refused || string(replyBytes) != "reply-a" || opened != 1 {
		t.Fatalf("first %#v reused %v refused %v opened %d", replyBytes, reused, refused, opened)
	}
	again, reused, refused := cache.decide([]byte("offer-a"), func([]byte) ([]byte, error) {
		t.Fatal("opened the same offer twice")
		return nil, nil
	})
	if !reused || refused || string(again) != "reply-a" {
		t.Fatalf("resend %q reused %v refused %v", again, reused, refused)
	}
	if _, reused, refused = cache.decide([]byte("offer-b"), func([]byte) ([]byte, error) {
		t.Fatal("opened a different offer")
		return nil, nil
	}); !refused || reused {
		t.Fatalf("different offer reused %v refused %v", reused, refused)
	}
}

func TestRelayHeaderHidesRequestID(t *testing.T) {
	const id = "11111111-1111-1111-1111-111111111111"
	caller, target, callerKey, targetKey := relayTestKeys(t)
	leftToken, err := deriveRelayToken(caller, targetKey, id, callerKey, targetKey)
	if err != nil {
		t.Fatal(err)
	}
	rightToken, err := deriveRelayToken(target, callerKey, id, callerKey, targetKey)
	if err != nil {
		t.Fatal(err)
	}
	if leftToken != rightToken {
		t.Fatalf("peers derived different tokens %q %q", leftToken, rightToken)
	}
	if !validRelayToken(leftToken) {
		t.Fatalf("token %q", leftToken)
	}

	var leftHeader, rightHeader bytes.Buffer
	if err := writeRelayHeader(&leftHeader, leftToken); err != nil {
		t.Fatal(err)
	}
	if err := writeRelayHeader(&rightHeader, rightToken); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(leftHeader.Bytes(), []byte(id)) || bytes.Contains(rightHeader.Bytes(), []byte(id)) {
		t.Fatalf("header contains request id: %q %q", leftHeader.String(), rightHeader.String())
	}
	if leftHeader.String() != rightHeader.String() {
		t.Fatalf("headers %q %q", leftHeader.String(), rightHeader.String())
	}
	want := "surface-relay-v2\n" + leftToken + "\n"
	if leftHeader.String() != want {
		t.Fatalf("header %q", leftHeader.String())
	}

	addr, copied := startSplicer(t)
	left, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = left.Close() })
	right, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = right.Close() })
	if err := writeRelayHeader(left, leftToken); err != nil {
		t.Fatal(err)
	}
	if err := writeRelayHeader(right, rightToken); err != nil {
		t.Fatal(err)
	}
	if err := writePrefix(left, []byte("paired")); err != nil {
		t.Fatal(err)
	}
	_ = right.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := readPrefix(bufio.NewReader(right))
	if err != nil || string(got) != "paired" {
		t.Fatalf("pair %q %v", got, err)
	}
	if bytes.Contains(copied.Bytes(), []byte(id)) {
		t.Fatal("spliced bytes contain the request id")
	}
}

func TestRelayHeaderRejectsV1AndMalformed(t *testing.T) {
	const id = "11111111-1111-1111-1111-111111111111"
	caller, _, callerKey, targetKey := relayTestKeys(t)
	token, err := deriveRelayToken(caller, targetKey, id, callerKey, targetKey)
	if err != nil {
		t.Fatal(err)
	}

	cases := []string{
		"surface-relay-v1\n" + id + "\n",
		"surface-relay-v1\n" + token + "\n",
		"surface-relay-v2\n" + id + "\n",
		"surface-relay-v2\n\n",
		"surface-relay-v2\nnot-a-token\n",
		"surface-relay-v2\n" + token + "=\n",
		"surface-relay-v2\n" + token[:len(token)-1] + "\n",
		"surface-relay-v3\n" + token + "\n",
	}
	for _, header := range cases {
		if _, err := readRelayHeader(bufio.NewReader(strings.NewReader(header))); err == nil {
			t.Fatalf("accepted %q", header)
		}
	}
	if err := writeRelayHeader(io.Discard, id); err == nil {
		t.Fatal("wrote request id as token")
	}
}

func relayTestKeys(t *testing.T) (*ecdh.PrivateKey, *ecdh.PrivateKey, string, string) {
	t.Helper()
	caller, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	target, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return caller, target, session.PublicText(caller.PublicKey()), session.PublicText(target.PublicKey())
}

func TestRelayReadStopsOnCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		accepted <- conn
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server := <-accepted
	t.Cleanup(func() { _ = server.Close() })

	link := newRelayLink(client)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	errc := make(chan error, 1)
	go func() {
		_, _, err := link.Read(ctx)
		errc <- err
	}()
	time.Sleep(30 * time.Millisecond)
	started := time.Now()
	cancel()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("read succeeded")
		}
		if time.Since(started) > time.Second {
			t.Fatalf("read returned after %s", time.Since(started))
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("read still blocked")
	}
	_ = server.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := server.Read(buf); err == nil {
		t.Fatal("relay socket still open")
	}
}

func TestRelayWriteStopsOnCancel(t *testing.T) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096)
		})
	}}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		accepted <- conn
	}()
	dialer := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4096)
		})
	}}
	client, err := dialer.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server := <-accepted
	t.Cleanup(func() { _ = server.Close() })
	fillTCPWrite(t, client)

	link := newRelayLink(client)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	errc := make(chan error, 1)
	go func() {
		errc <- link.Write(ctx, 0, []byte{7})
	}()
	time.Sleep(30 * time.Millisecond)
	started := time.Now()
	cancel()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("write succeeded")
		}
		if time.Since(started) > time.Second {
			t.Fatalf("write returned after %s", time.Since(started))
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("write still blocked")
	}
	_ = client.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := client.Write([]byte{9}); err == nil || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("relay socket still open: %v", err)
	}
}

func fillTCPWrite(t *testing.T, conn net.Conn) {
	t.Helper()
	defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	if !writeUntilBlock(conn, bytes.Repeat([]byte{1}, 1024), 64) {
		t.Fatal("write buffer did not fill")
	}
}

func writeUntilBlock(conn net.Conn, payload []byte, limit int) bool {
	for i := 0; i < limit; i++ {
		_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := conn.Write(payload); err != nil {
			return true
		}
	}
	return false
}

func startSplicer(t *testing.T) (string, *lockedBuffer) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	out := &lockedBuffer{}
	go serveSplice(ln, out)
	return ln.Addr().String(), out
}

func serveSplice(ln net.Listener, out *lockedBuffer) {
	type half struct {
		c net.Conn
		r io.Reader
	}
	var mu sync.Mutex
	wait := map[string]half{}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			reader := bufio.NewReader(conn)
			id, err := readRelayHeader(reader)
			if err != nil {
				_ = conn.Close()
				return
			}
			mu.Lock()
			other, ok := wait[id]
			if !ok {
				wait[id] = half{c: conn, r: reader}
				mu.Unlock()
				return
			}
			delete(wait, id)
			mu.Unlock()
			spliceBoth(reader, conn, other.r, other.c, out)
		}(conn)
	}
}

func spliceBoth(a io.Reader, aConn net.Conn, b io.Reader, bConn net.Conn, out *lockedBuffer) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyTrace(a, bConn, out)
	}()
	go func() {
		defer wg.Done()
		copyTrace(b, aConn, out)
	}()
	wg.Wait()
	_ = aConn.Close()
	_ = bConn.Close()
}

func copyTrace(src io.Reader, dst net.Conn, out *lockedBuffer) {
	buf := make([]byte, 1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			_, _ = out.Write(buf[:n])
			_, _ = dst.Write(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

func (l *lockedBuffer) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.b.Bytes()...)
}
