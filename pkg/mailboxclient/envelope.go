package mailboxclient

import (
	"encoding/base64"
	"strings"
)

// SessionEnvelopePrefix marks a mailbox line that carries a pkg/session envelope.
const SessionEnvelopePrefix = "surface-session-v1:"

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
