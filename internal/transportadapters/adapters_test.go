package transportadapters

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestUDPRoundTrip(t *testing.T) {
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
	link := NewUDP(sideA, sideB.LocalAddr().(*net.UDPAddr))
	if _, err := sideB.WriteToUDP([]byte("ping"), sideA.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	msg, err := link.Read(ctx)
	if err != nil || string(msg) != "ping" {
		t.Fatalf("udp %q %v", msg, err)
	}
}

func TestRelayPrefixRoundTrip(t *testing.T) {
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
	left := NewRelay(client)
	right := NewRelay(server)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := left.Write(ctx, []byte("frame")); err != nil {
		t.Fatal(err)
	}
	got, err := right.Read(ctx)
	if err != nil || string(got) != "frame" {
		t.Fatalf("relay %q %v", got, err)
	}
}
