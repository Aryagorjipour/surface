package conv

import (
	"crypto/ed25519"
	"encoding/binary"
)

const (
	groupMagic       = "surface-group-v1"
	groupVersion     = 1
	groupNonceLen    = 16
	groupKindLine    = 1
	groupKindControl = 2
)

type groupOp uint8

const (
	groupOpAdd groupOp = iota + 1
	groupOpRemove
	groupOpLeave
)

type groupLine struct {
	Group GroupID
	From  string
	Seq   uint64
	Text  string
}

type groupControl struct {
	Group     GroupID
	Seq       uint64
	Op        groupOp
	Actor     string
	Target    string
	TargetPub ed25519.PublicKey
	Time      int64
	Nonce     []byte
	Sig       []byte
}

func isGroupPayload(payload string) bool {
	return len(payload) >= len(groupMagic)+2 && payload[:len(groupMagic)] == groupMagic
}

func peekGroupKind(payload string) (byte, error) {
	raw := []byte(payload)
	if !isGroupPayload(payload) {
		return 0, ErrInvalidGroupControl
	}
	off := len(groupMagic)
	if raw[off] != groupVersion {
		return 0, ErrInvalidGroupControl
	}
	return raw[off+1], nil
}

func encodeGroupLine(id GroupID, from string, seq uint64, text string) (string, error) {
	if id == "" || from == "" || seq == 0 {
		return "", ErrInvalidGroupControl
	}
	var out []byte
	out = append(out, groupMagic...)
	out = append(out, groupVersion, groupKindLine)
	out = appendGroupField(out, []byte(id))
	out = appendGroupField(out, []byte(from))
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	out = append(out, seqBuf[:]...)
	out = appendGroupField(out, []byte(text))
	return string(out), nil
}

func decodeGroupLine(payload string) (groupLine, error) {
	raw := []byte(payload)
	off, err := groupBodyOffset(raw, groupKindLine)
	if err != nil {
		return groupLine{}, err
	}
	id, off, err := readGroupField(raw, off)
	if err != nil {
		return groupLine{}, err
	}
	from, off, err := readGroupField(raw, off)
	if err != nil {
		return groupLine{}, err
	}
	if off+8 > len(raw) {
		return groupLine{}, ErrInvalidGroupControl
	}
	seq := binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	text, off, err := readGroupField(raw, off)
	if err != nil {
		return groupLine{}, err
	}
	if off != len(raw) || seq == 0 || len(id) == 0 || len(from) == 0 {
		return groupLine{}, ErrInvalidGroupControl
	}
	return groupLine{Group: GroupID(id), From: string(from), Seq: seq, Text: string(text)}, nil
}

func encodeGroupControl(ctrl groupControl) (string, error) {
	if ctrl.Group == "" || ctrl.Actor == "" || ctrl.Seq == 0 || len(ctrl.Nonce) != groupNonceLen || len(ctrl.Sig) != ed25519.SignatureSize {
		return "", ErrInvalidGroupControl
	}
	var out []byte
	out = append(out, groupMagic...)
	out = append(out, groupVersion, groupKindControl)
	out = append(out, ctrl.signedBytes()...)
	out = append(out, ctrl.Sig...)
	return string(out), nil
}

func decodeGroupControl(payload string) (groupControl, error) {
	raw := []byte(payload)
	off, err := groupBodyOffset(raw, groupKindControl)
	if err != nil {
		return groupControl{}, err
	}
	ctrl, off, err := readGroupControlBody(raw, off)
	if err != nil {
		return groupControl{}, err
	}
	if off+ed25519.SignatureSize != len(raw) {
		return groupControl{}, ErrInvalidGroupControl
	}
	ctrl.Sig = append([]byte(nil), raw[off:]...)
	return ctrl, nil
}

func (c groupControl) signedBytes() []byte {
	var out []byte
	out = appendGroupField(out, []byte(c.Group))
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], c.Seq)
	out = append(out, seqBuf[:]...)
	out = append(out, byte(c.Op))
	out = appendGroupField(out, []byte(c.Actor))
	out = appendGroupField(out, []byte(c.Target))
	out = appendGroupField(out, c.TargetPub)
	var timeBuf [8]byte
	binary.BigEndian.PutUint64(timeBuf[:], uint64(c.Time))
	out = append(out, timeBuf[:]...)
	out = appendGroupField(out, c.Nonce)
	return out
}

func readGroupControlBody(raw []byte, off int) (groupControl, int, error) {
	id, off, err := readGroupField(raw, off)
	if err != nil {
		return groupControl{}, 0, err
	}
	if off+8+1 > len(raw) {
		return groupControl{}, 0, ErrInvalidGroupControl
	}
	seq := binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	op := groupOp(raw[off])
	off++
	actor, off, err := readGroupField(raw, off)
	if err != nil {
		return groupControl{}, 0, err
	}
	target, off, err := readGroupField(raw, off)
	if err != nil {
		return groupControl{}, 0, err
	}
	pub, off, err := readGroupField(raw, off)
	if err != nil {
		return groupControl{}, 0, err
	}
	if off+8 > len(raw) {
		return groupControl{}, 0, ErrInvalidGroupControl
	}
	ts := int64(binary.BigEndian.Uint64(raw[off : off+8]))
	off += 8
	nonce, off, err := readGroupField(raw, off)
	if err != nil {
		return groupControl{}, 0, err
	}
	if seq == 0 || len(id) == 0 || len(actor) == 0 {
		return groupControl{}, 0, ErrInvalidGroupControl
	}
	return groupControl{
		Group:     GroupID(id),
		Seq:       seq,
		Op:        op,
		Actor:     string(actor),
		Target:    string(target),
		TargetPub: append(ed25519.PublicKey(nil), pub...),
		Time:      ts,
		Nonce:     append([]byte(nil), nonce...),
	}, off, nil
}

func groupBodyOffset(raw []byte, kind byte) (int, error) {
	if len(raw) < len(groupMagic)+2 || string(raw[:len(groupMagic)]) != groupMagic {
		return 0, ErrInvalidGroupControl
	}
	if raw[len(groupMagic)] != groupVersion || raw[len(groupMagic)+1] != kind {
		return 0, ErrInvalidGroupControl
	}
	return len(groupMagic) + 2, nil
}

func appendGroupField(dst, field []byte) []byte {
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(field)))
	dst = append(dst, n[:]...)
	return append(dst, field...)
}

func readGroupField(raw []byte, off int) ([]byte, int, error) {
	if off+2 > len(raw) {
		return nil, 0, ErrInvalidGroupControl
	}
	n := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if off+n > len(raw) {
		return nil, 0, ErrInvalidGroupControl
	}
	return raw[off : off+n], off + n, nil
}
