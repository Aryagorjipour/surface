package transportadapters

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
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
	frame[0] = 0x03
	frame[1] = 3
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

func TestStrayFragmentDoesNotBlockRealPair(t *testing.T) {
	large := bytes.Repeat([]byte{0x03}, 1800)
	large[1] = 3
	parts, err := splitDatagrams(large, MaxCarrierMessage)
	if err != nil {
		t.Fatal(err)
	}
	stray := append([]byte(nil), parts[0]...)
	stray[2] ^= 0xff
	r := newReassembler(MaxCarrierMessage)
	now := time.Now()
	if _, ok := r.push(stray, now); ok {
		t.Fatal("stray fragment completed")
	}
	if _, ok := r.push(parts[1], now); ok {
		t.Fatal("real second fragment completed before the pair")
	}
	got, ok := r.push(parts[0], now)
	if !ok || !bytes.Equal(got, large) {
		t.Fatal("real pair did not replace the stray fragment")
	}
}

func TestReassemblerCopiesPlainDatagram(t *testing.T) {
	buf := []byte{0x03, 0x02, 0x09}
	r := newReassembler(MaxCarrierMessage)
	got, ok := r.push(buf, time.Now())
	if !ok {
		t.Fatal("plain datagram dropped")
	}
	buf[0] = 0xff
	if got[0] != 0x03 {
		t.Fatal("reassembler returned the read buffer")
	}
}

func TestWireV2LongFrameStaysOneDatagram(t *testing.T) {
	v2 := bytes.Repeat([]byte{0x03}, 1800)
	v2[1] = 2
	v3 := bytes.Repeat([]byte{0x03}, 1800)
	v3[1] = 3

	sideA, sideB := listenUDPPair(t)
	link := NewUDP(sideA, sideB.LocalAddr().(*net.UDPAddr))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := link.Write(ctx, v2); err != nil {
		t.Fatal(err)
	}
	got := readUDP(t, sideB)
	if !bytes.Equal(got, v2) {
		t.Fatalf("wire-v2 datagram changed: %d", len(got))
	}
	if err := link.Write(ctx, v3); err != nil {
		t.Fatal(err)
	}
	first := readUDP(t, sideB)
	second := readUDP(t, sideB)
	if !isFragment(first) || !isFragment(second) {
		t.Fatal("wire-v3 frame was not fragmented")
	}

	key, err := session.NewHandshakeKey()
	if err != nil {
		t.Fatal(err)
	}
	aead, err := iceAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	ice := &ICE{aead: aead}
	sealedV2, err := ice.sealFrame(v2)
	if err != nil {
		t.Fatal(err)
	}
	parts, err := datagramsForFrame(v2, sealedV2, MaxCarrierMessage+iceSealOverhead+4)
	if err != nil || len(parts) != 1 || !bytes.Equal(parts[0], sealedV2) {
		t.Fatalf("ice wire-v2 parts %d %v", len(parts), err)
	}
	sealedV3, err := ice.sealFrame(v3)
	if err != nil {
		t.Fatal(err)
	}
	parts, err = datagramsForFrame(v3, sealedV3, MaxCarrierMessage+iceSealOverhead+4)
	if err != nil || len(parts) != 2 {
		t.Fatalf("ice wire-v3 parts %d %v", len(parts), err)
	}
}

func listenUDPPair(t *testing.T) (*net.UDPConn, *net.UDPConn) {
	t.Helper()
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
	return sideA, sideB
}

func readUDP(t *testing.T, conn *net.UDPConn) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), buf[:n]...)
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
