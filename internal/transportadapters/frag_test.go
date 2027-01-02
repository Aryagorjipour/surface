package transportadapters

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

func TestFragmentRoundTripAndIdentity(t *testing.T) {
	small := bytes.Repeat([]byte{0x01}, 149)
	parts, err := splitDatagrams(small, MaxCarrierMessage)
	if err != nil || len(parts) != 1 || !bytes.Equal(parts[0], small) {
		t.Fatalf("small frame changed: %d %v", len(parts), err)
	}

	large := bytes.Repeat([]byte{0x02}, 1717)
	parts, err = splitDatagrams(large, MaxCarrierMessage)
	if err != nil || len(parts) != 2 {
		t.Fatalf("split %d %v", len(parts), err)
	}
	for _, part := range parts {
		if len(part) > fragMaxDatagram {
			t.Fatalf("fragment %d exceeds %d", len(part), fragMaxDatagram)
		}
		if !isFragment(part) {
			t.Fatal("large frame was not fragmented")
		}
	}
	r := newReassembler(MaxCarrierMessage)
	now := time.Now()
	if _, ok := r.push(parts[1], now); ok {
		t.Fatal("second fragment completed early")
	}
	got, ok := r.push(parts[0], now)
	if !ok || !bytes.Equal(got, large) {
		t.Fatalf("reordered reassembly failed %v", ok)
	}
}

func TestFragmentLossDuplicateOverlapAndBadCount(t *testing.T) {
	large := bytes.Repeat([]byte{0x03}, 1800)
	parts, err := splitDatagrams(large, MaxCarrierMessage)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	lost := newReassembler(MaxCarrierMessage)
	if _, ok := lost.push(parts[0], now); ok {
		t.Fatal("loss completed")
	}
	if _, ok := lost.push(parts[0], now.Add(fragTimeout+time.Millisecond)); ok {
		t.Fatal("expired partial completed")
	}

	dup := newReassembler(MaxCarrierMessage)
	if _, ok := dup.push(parts[0], now); ok {
		t.Fatal("first fragment completed")
	}
	if _, ok := dup.push(parts[0], now); ok {
		t.Fatal("duplicate completed")
	}
	got, ok := dup.push(parts[1], now)
	if !ok || !bytes.Equal(got, large) {
		t.Fatal("duplicate blocked reassembly")
	}

	bad := append([]byte(nil), parts[0]...)
	bad[7] = 3
	r := newReassembler(MaxCarrierMessage)
	if _, ok := r.push(bad, now); ok {
		t.Fatal("bad count accepted")
	}

	oversize := append(append([]byte(nil), parts[0]...), bytes.Repeat([]byte{0x04}, fragMaxDatagram)...)
	if _, ok := r.push(oversize, now); ok {
		t.Fatal("oversize fragment accepted")
	}

	if _, err := splitDatagrams(bytes.Repeat([]byte{0x05}, fragMaxCount*fragMaxPayload+1), 4096); err == nil {
		t.Fatal("oversize frame split")
	}
}

func TestUDPFragmentRoundTrip(t *testing.T) {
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
	linkA := NewUDP(sideA, sideB.LocalAddr().(*net.UDPAddr))
	linkB := NewUDP(sideB, sideA.LocalAddr().(*net.UDPAddr))
	frame := bytes.Repeat([]byte{0x11}, 1717)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := linkA.Write(ctx, frame); err != nil {
		t.Fatal(err)
	}
	got, err := linkB.Read(ctx)
	if err != nil || !bytes.Equal(got, frame) {
		t.Fatalf("udp fragment read %d %v", len(got), err)
	}
}

func FuzzReassembler(f *testing.F) {
	f.Add([]byte{0x01, 0x02, 0x03})
	f.Add([]byte{fragMagic0, fragMagic1, 0, 0, 0, 1, 0, 2, 0x11})
	f.Add(bytes.Repeat([]byte{0x53}, 1200))
	f.Fuzz(func(t *testing.T, datagram []byte) {
		r := newReassembler(MaxCarrierMessage)
		_, _ = r.push(datagram, time.Now())
		_, _ = r.push(datagram, time.Now())
	})
}
