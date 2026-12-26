package session

import (
	"encoding/binary"
)

const (
	envelopeMagic     = "SX"
	envelopeVersion   = 1
	envelopeVersionPQ = 2
	envelopeInitial   = 1
	envelopeRatchet   = 2
	maxEnvelopePQ     = 2048
	maxEnvelopeCT     = 1 << 16
)

// EncodeInitial serializes an X3DH initial message for mailbox delivery.
// Classic messages stay on envelope version 1. Hybrid PQXDH messages use
// version 2 and carry PQPreKeyID. The PQ shared secret is never included.
func EncodeInitial(msg *X3DHInitialMessage) ([]byte, error) {
	if msg == nil {
		return nil, ErrRefused
	}
	if err := checkX25519(msg.IdentityKey); err != nil {
		return nil, err
	}
	if err := checkX25519(msg.EphemeralKey); err != nil {
		return nil, err
	}
	if len(msg.Payload.Ciphertext) == 0 || len(msg.Payload.Ciphertext) > maxEnvelopeCT {
		return nil, ErrRefused
	}
	if len(msg.PQCiphertext) > maxEnvelopePQ {
		return nil, ErrRefused
	}
	version := byte(envelopeVersion)
	if msg.PQPreKeyID != 0 {
		if len(msg.PQCiphertext) != pqCiphertextSize {
			return nil, ErrRefused
		}
		version = envelopeVersionPQ
	}
	out := make([]byte, 0, 8+32+32+4+1+4+ratchetHeaderSize+2+len(msg.Payload.Ciphertext)+2+len(msg.PQCiphertext))
	out = append(out, envelopeMagic...)
	out = append(out, version, envelopeInitial)
	out = append(out, msg.IdentityKey...)
	out = append(out, msg.EphemeralKey...)
	out = appendU32(out, msg.SignedPreKeyID)
	var flags byte
	if msg.HasOneTimePreKey {
		flags = 1
	}
	out = append(out, flags)
	out = appendU32(out, msg.OneTimePreKeyID)
	out = append(out, msg.Payload.Header.Canonical()...)
	out = appendU16(out, uint16(len(msg.Payload.Ciphertext)))
	out = append(out, msg.Payload.Ciphertext...)
	if version == envelopeVersionPQ {
		out = appendU32(out, msg.PQPreKeyID)
	}
	out = appendU16(out, uint16(len(msg.PQCiphertext)))
	out = append(out, msg.PQCiphertext...)
	return out, nil
}

// DecodeInitial parses an [EncodeInitial] blob.
func DecodeInitial(raw []byte) (*X3DHInitialMessage, error) {
	kind, initial, _, err := DecodeEnvelope(raw)
	if err != nil {
		return nil, err
	}
	if kind != envelopeInitial || initial == nil {
		return nil, ErrRefused
	}
	return initial, nil
}

// EncodeRatchet serializes one Double Ratchet message for mailbox delivery.
func EncodeRatchet(msg RatchetMessage) ([]byte, error) {
	if len(msg.Ciphertext) == 0 || len(msg.Ciphertext) > maxEnvelopeCT {
		return nil, ErrRefused
	}
	out := make([]byte, 0, 4+ratchetHeaderSize+2+len(msg.Ciphertext))
	out = append(out, envelopeMagic...)
	out = append(out, envelopeVersion, envelopeRatchet)
	out = append(out, msg.Header.Canonical()...)
	out = appendU16(out, uint16(len(msg.Ciphertext)))
	out = append(out, msg.Ciphertext...)
	return out, nil
}

// DecodeRatchet parses an [EncodeRatchet] blob.
func DecodeRatchet(raw []byte) (RatchetMessage, error) {
	kind, _, ratchet, err := DecodeEnvelope(raw)
	if err != nil {
		return RatchetMessage{}, err
	}
	if kind != envelopeRatchet {
		return RatchetMessage{}, ErrRefused
	}
	return ratchet, nil
}

// EnvelopeKind reports whether raw is an initial or follow-up session envelope.
func EnvelopeKind(raw []byte) (byte, error) {
	kind, _, _, err := DecodeEnvelope(raw)
	return kind, err
}

const (
	// EnvelopeInitial is the mailbox envelope kind for an X3DH initial message.
	EnvelopeInitial = envelopeInitial
	// EnvelopeRatchet is the mailbox envelope kind for a follow-up Double Ratchet message.
	EnvelopeRatchet = envelopeRatchet
)

// DecodeEnvelope parses a versioned session envelope.
func DecodeEnvelope(raw []byte) (kind byte, initial *X3DHInitialMessage, ratchet RatchetMessage, err error) {
	if len(raw) < 4 || string(raw[:2]) != envelopeMagic {
		return 0, nil, RatchetMessage{}, ErrRefused
	}
	version := raw[2]
	if version != envelopeVersion && version != envelopeVersionPQ {
		return 0, nil, RatchetMessage{}, ErrRefused
	}
	kind = raw[3]
	rest := raw[4:]
	switch kind {
	case envelopeInitial:
		msg, n, perr := parseInitial(rest, version)
		if perr != nil || n != len(rest) {
			return 0, nil, RatchetMessage{}, ErrRefused
		}
		return kind, msg, RatchetMessage{}, nil
	case envelopeRatchet:
		if version != envelopeVersion {
			return 0, nil, RatchetMessage{}, ErrRefused
		}
		msg, n, perr := parseRatchet(rest)
		if perr != nil || n != len(rest) {
			return 0, nil, RatchetMessage{}, ErrRefused
		}
		return kind, nil, msg, nil
	default:
		return 0, nil, RatchetMessage{}, ErrRefused
	}
}

func parseInitial(raw []byte, version byte) (*X3DHInitialMessage, int, error) {
	need := 32 + 32 + 4 + 1 + 4 + ratchetHeaderSize + 2
	if version == envelopeVersionPQ {
		need += 4
	}
	if len(raw) < need {
		return nil, 0, ErrRefused
	}
	msg := &X3DHInitialMessage{
		IdentityKey:     append([]byte(nil), raw[:32]...),
		EphemeralKey:    append([]byte(nil), raw[32:64]...),
		SignedPreKeyID:  binary.BigEndian.Uint32(raw[64:68]),
		OneTimePreKeyID: binary.BigEndian.Uint32(raw[69:73]),
	}
	if err := checkX25519(msg.IdentityKey); err != nil {
		return nil, 0, err
	}
	if err := checkX25519(msg.EphemeralKey); err != nil {
		return nil, 0, err
	}
	switch raw[68] {
	case 0:
		msg.HasOneTimePreKey = false
	case 1:
		msg.HasOneTimePreKey = true
	default:
		return nil, 0, ErrRefused
	}
	header, err := parseHeader(raw[73 : 73+ratchetHeaderSize])
	if err != nil {
		return nil, 0, err
	}
	off := 73 + ratchetHeaderSize
	ctLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if ctLen < 1 || ctLen > maxEnvelopeCT || len(raw) < off+ctLen+2 {
		return nil, 0, ErrRefused
	}
	msg.Payload = RatchetMessage{Header: header, Ciphertext: append([]byte(nil), raw[off:off+ctLen]...)}
	off += ctLen
	if version == envelopeVersionPQ {
		if len(raw) < off+4+2 {
			return nil, 0, ErrRefused
		}
		msg.PQPreKeyID = binary.BigEndian.Uint32(raw[off : off+4])
		off += 4
		if msg.PQPreKeyID == 0 {
			return nil, 0, ErrRefused
		}
	}
	pqLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if pqLen > maxEnvelopePQ || len(raw) < off+pqLen {
		return nil, 0, ErrRefused
	}
	if version == envelopeVersionPQ && pqLen != pqCiphertextSize {
		return nil, 0, ErrRefused
	}
	if pqLen > 0 {
		msg.PQCiphertext = append([]byte(nil), raw[off:off+pqLen]...)
	}
	off += pqLen
	return msg, off, nil
}

func parseRatchet(raw []byte) (RatchetMessage, int, error) {
	if len(raw) < ratchetHeaderSize+2 {
		return RatchetMessage{}, 0, ErrRefused
	}
	header, err := parseHeader(raw[:ratchetHeaderSize])
	if err != nil {
		return RatchetMessage{}, 0, err
	}
	ctLen := int(binary.BigEndian.Uint16(raw[ratchetHeaderSize : ratchetHeaderSize+2]))
	off := ratchetHeaderSize + 2
	if ctLen < 1 || ctLen > maxEnvelopeCT || len(raw) < off+ctLen {
		return RatchetMessage{}, 0, ErrRefused
	}
	return RatchetMessage{Header: header, Ciphertext: append([]byte(nil), raw[off:off+ctLen]...)}, off + ctLen, nil
}

func parseHeader(raw []byte) (RatchetHeader, error) {
	if len(raw) != ratchetHeaderSize {
		return RatchetHeader{}, ErrRefused
	}
	var header RatchetHeader
	copy(header.DH[:], raw[:32])
	header.PN = binary.BigEndian.Uint32(raw[32:36])
	header.N = binary.BigEndian.Uint32(raw[36:40])
	if err := checkX25519(header.DH[:]); err != nil {
		return RatchetHeader{}, err
	}
	return header, nil
}

func appendU32(dst []byte, v uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	return append(dst, buf[:]...)
}

func appendU16(dst []byte, v uint16) []byte {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], v)
	return append(dst, buf[:]...)
}
