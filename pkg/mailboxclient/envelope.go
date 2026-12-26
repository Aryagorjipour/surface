package mailboxclient

import (
	"encoding/base64"
	"strings"
)

// SessionEnvelopePrefix marks a mailbox line that carries a pkg/session envelope.
const SessionEnvelopePrefix = "surface-session-v1:"

// HybridMailboxPrefix marks a mailbox line that carries a hybrid HPKE blob.
const HybridMailboxPrefix = "surface-hpke-v1:"

// EncodeSessionLine wraps a session envelope as a mailbox line.
func EncodeSessionLine(payload []byte) (string, error) {
	if len(payload) == 0 {
		return "", ErrInvalid
	}
	line := SessionEnvelopePrefix + base64.RawURLEncoding.EncodeToString(payload)
	if _, err := ParseLine(line); err != nil {
		return "", err
	}
	return line, nil
}

// DecodeSessionLine returns the session envelope when text is a session line.
func DecodeSessionLine(text string) ([]byte, bool, error) {
	rest, ok := strings.CutPrefix(text, SessionEnvelopePrefix)
	if !ok {
		return nil, false, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(raw) == 0 {
		return nil, true, ErrInvalid
	}
	return raw, true, nil
}

// EncodeHybridMailboxLine wraps a hybrid HPKE blob as a mailbox line.
func EncodeHybridMailboxLine(blob []byte) (string, error) {
	if len(blob) == 0 {
		return "", ErrInvalid
	}
	line := HybridMailboxPrefix + base64.RawURLEncoding.EncodeToString(blob)
	if _, err := ParseLine(line); err != nil {
		return "", err
	}
	return line, nil
}

// DecodeHybridMailboxLine returns the hybrid HPKE blob when text is a hybrid line.
func DecodeHybridMailboxLine(text string) ([]byte, bool, error) {
	rest, ok := strings.CutPrefix(text, HybridMailboxPrefix)
	if !ok {
		return nil, false, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(raw) == 0 {
		return nil, true, ErrInvalid
	}
	return raw, true, nil
}
