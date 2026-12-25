package conv

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"

	"github.com/Aryagorjipour/surface/pkg/session"
)

const relayMagic = "surface-relay-v2"

// DeriveRelayToken returns the opaque relay pairing token for one request.
// Both peers compute the same token from X25519(my identity, peer identity)
// and the request id. The relay sees only this token.
// peerKey, callerKey, and targetKey are unpadded base64url identity public keys.
func DeriveRelayToken(mine *ecdh.PrivateKey, peerKey, requestID, callerKey, targetKey string) (string, error) {
	if mine == nil || requestID == "" || callerKey == "" || targetKey == "" {
		return "", fmt.Errorf("refused")
	}
	peer, err := session.ParsePublic(peerKey)
	if err != nil {
		return "", fmt.Errorf("refused")
	}
	if _, err := session.ParsePublic(callerKey); err != nil {
		return "", fmt.Errorf("refused")
	}
	if _, err := session.ParsePublic(targetKey); err != nil {
		return "", fmt.Errorf("refused")
	}
	shared, err := mine.ECDH(peer)
	if err != nil {
		return "", fmt.Errorf("refused")
	}
	defer clear(shared)
	mac := hmac.New(sha256.New, shared)
	_, _ = mac.Write(relayMACInput(requestID, callerKey, targetKey))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func relayMACInput(requestID, callerKey, targetKey string) []byte {
	var out []byte
	out = appendRelayLen(out, []byte(relayMagic))
	out = appendRelayLen(out, []byte(requestID))
	out = appendRelayLen(out, []byte(callerKey))
	out = appendRelayLen(out, []byte(targetKey))
	return out
}

func appendRelayLen(dst, field []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(field)))
	dst = append(dst, n[:]...)
	return append(dst, field...)
}
