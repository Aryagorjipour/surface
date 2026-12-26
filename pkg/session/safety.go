package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	safetyVersion    = 1
	safetyIterations = 5200
	safetyHashBytes  = 30
	safetyLabel      = "surface-safety-v1"
	safetyQRPrefix   = "surface-safety-v1:"
)

// SafetyFingerprint is the deterministic safety number for two identity keys.
type SafetyFingerprint struct {
	// Display is 60 decimal digits in 12 groups of 5.
	Display string
	// QRPayload is a compact versioned encoding of the same fingerprint.
	QRPayload []byte
}

// SafetyNumber returns the symmetric safety number for two 32-byte X25519 identity public keys.
// SafetyNumber(A, B) equals SafetyNumber(B, A).
func SafetyNumber(pubA, pubB []byte) (SafetyFingerprint, error) {
	if err := checkX25519(pubA); err != nil {
		return SafetyFingerprint{}, err
	}
	if err := checkX25519(pubB); err != nil {
		return SafetyFingerprint{}, err
	}
	first, second := pubA, pubB
	if bytes.Compare(pubA, pubB) > 0 {
		first, second = pubB, pubA
	}
	left := safetyDigest(first)
	right := safetyDigest(second)
	raw := append(append([]byte(nil), left...), right...)
	return SafetyFingerprint{
		Display:   formatSafetyDisplay(raw),
		QRPayload: []byte(safetyQRPrefix + base64.RawURLEncoding.EncodeToString(raw)),
	}, nil
}

func safetyDigest(pub []byte) []byte {
	h := sha256.New()
	var ver [2]byte
	binary.BigEndian.PutUint16(ver[:], safetyVersion)
	_, _ = h.Write(ver[:])
	_, _ = h.Write([]byte(safetyLabel))
	_, _ = h.Write(pub)
	sum := h.Sum(nil)
	for i := 0; i < safetyIterations; i++ {
		h.Reset()
		_, _ = h.Write(sum)
		_, _ = h.Write(pub)
		sum = h.Sum(sum[:0])
	}
	return append([]byte(nil), sum[:safetyHashBytes]...)
}

func formatSafetyDisplay(raw []byte) string {
	groups := make([]string, 0, 12)
	for i := 0; i < 12; i++ {
		chunk := raw[i*5 : i*5+5]
		n := binary.BigEndian.Uint64(append([]byte{0, 0, 0}, chunk...))
		groups = append(groups, fmt.Sprintf("%05d", n%100000))
	}
	return strings.Join(groups, " ")
}
