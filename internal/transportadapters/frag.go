package transportadapters

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
)

const (
	// fragMagic0 and fragMagic1 are the fragment discriminator "SF".
	// A current ICE sealed frame starts with a 4-byte length whose high byte is 0x00,
	// because the sealed length is at most MaxCarrierMessage+iceSealOverhead (2080).
	// A current UDP session frame starts with a type byte 0x01..0x06.
	// Neither starts with 'S', so a v0.6.x peer never sees a fragment header on a
	// frame that already fits in one datagram, and those frames stay byte-identical.
	fragMagic0 = 'S'
	fragMagic1 = 'F'

	fragHeaderSize  = 8
	fragMaxDatagram = 1200
	fragMaxPayload  = fragMaxDatagram - fragHeaderSize
	fragMaxCount    = 2
	fragTimeout     = 2 * time.Second
)

func fragmentWireV3(frame []byte) bool {
	return len(frame) >= 2 && frame[1] == session.WireVersionV3 && len(frame) > fragMaxDatagram
}

func datagramsForFrame(plain, payload []byte, maxTotal int) ([][]byte, error) {
	if !fragmentWireV3(plain) {
		if len(payload) < 1 || len(payload) > maxTotal {
			return nil, errFragment
		}
		return [][]byte{payload}, nil
	}
	return splitDatagrams(payload, maxTotal)
}

func isFragment(datagram []byte) bool {
	return len(datagram) >= fragHeaderSize && datagram[0] == fragMagic0 && datagram[1] == fragMagic1
}

func splitDatagrams(frame []byte, maxTotal int) ([][]byte, error) {
	if len(frame) < 1 || len(frame) > maxTotal {
		return nil, errFragment
	}
	if len(frame) <= fragMaxDatagram {
		return [][]byte{frame}, nil
	}
	if len(frame) > fragMaxCount*fragMaxPayload {
		return nil, errFragment
	}
	var id [4]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	out := make([][]byte, 0, fragMaxCount)
	for index, start := 0, 0; start < len(frame); index, start = index+1, start+fragMaxPayload {
		end := start + fragMaxPayload
		if end > len(frame) {
			end = len(frame)
		}
		part := make([]byte, fragHeaderSize+end-start)
		part[0] = fragMagic0
		part[1] = fragMagic1
		copy(part[2:6], id[:])
		part[6] = byte(index)
		part[7] = fragMaxCount
		copy(part[fragHeaderSize:], frame[start:end])
		out = append(out, part)
	}
	if len(out) > fragMaxCount {
		return nil, errFragment
	}
	return out, nil
}

type fragmentBuf struct {
	id      uint32
	count   byte
	parts   [fragMaxCount][]byte
	got     [fragMaxCount]bool
	started time.Time
	bytes   int
}

type reassembler struct {
	maxTotal int
	cur      *fragmentBuf
}

func newReassembler(maxTotal int) *reassembler {
	return &reassembler{maxTotal: maxTotal}
}

// push accepts one datagram. A non-fragment datagram is returned as-is when no
// reassembly is in flight. Fragments are held until both parts arrive.
// Duplicates, overlaps, mismatched counts, and expired partials are dropped.
// A fragment with a new id replaces the in-flight partial.
func (r *reassembler) push(datagram []byte, now time.Time) ([]byte, bool) {
	if r == nil {
		return nil, false
	}
	if r.cur != nil && now.Sub(r.cur.started) > fragTimeout {
		r.cur = nil
	}
	if !isFragment(datagram) {
		if len(datagram) < 1 || len(datagram) > r.maxTotal {
			return nil, false
		}
		return append([]byte(nil), datagram...), true
	}
	if len(datagram) > fragMaxDatagram {
		return nil, false
	}
	id := binary.BigEndian.Uint32(datagram[2:6])
	index := datagram[6]
	count := datagram[7]
	payload := datagram[fragHeaderSize:]
	if count != fragMaxCount || index >= count || len(payload) < 1 || len(payload) > fragMaxPayload {
		return nil, false
	}
	if r.cur == nil || r.cur.id != id {
		r.cur = &fragmentBuf{id: id, count: count, started: now}
	}
	if r.cur.count != count {
		return nil, false
	}
	if r.cur.got[index] {
		return nil, false
	}
	if r.cur.bytes+len(payload) > r.maxTotal {
		r.cur = nil
		return nil, false
	}
	r.cur.parts[index] = append([]byte(nil), payload...)
	r.cur.got[index] = true
	r.cur.bytes += len(payload)
	if !r.cur.got[0] || !r.cur.got[1] {
		return nil, false
	}
	out := make([]byte, 0, r.cur.bytes)
	out = append(out, r.cur.parts[0]...)
	out = append(out, r.cur.parts[1]...)
	r.cur = nil
	if len(out) < 1 || len(out) > r.maxTotal {
		return nil, false
	}
	return out, true
}

var errFragment = errors.New("refused")
