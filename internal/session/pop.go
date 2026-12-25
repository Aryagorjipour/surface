package session

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
)

const popLabel = "surface-pop-v1"

// NewChallengeNonce returns 32 random bytes for one proof-of-possession challenge.
func NewChallengeNonce() ([]byte, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return nonce, nil
}

// ProveChallenge returns the HMAC proof for one X25519 challenge.
// shared = X25519(client private key, server ephemeral public key).
// The MAC key is HKDF-SHA256 of that secret, salted with the nonce, labeled surface-pop-v1.
func ProveChallenge(priv *ecdh.PrivateKey, serverPubText, challengeID, nonceText, clientPubText string) (string, error) {
	mac, err := challengeMAC(priv, serverPubText, challengeID, nonceText, clientPubText)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(mac), nil
}

// CheckChallenge reports whether proof matches the X25519 challenge for clientPubText.
func CheckChallenge(serverPriv *ecdh.PrivateKey, clientPubText, challengeID, nonceText, proof string) bool {
	if serverPriv == nil {
		return false
	}
	want, err := challengeMAC(serverPriv, clientPubText, challengeID, nonceText, clientPubText)
	if err != nil {
		return false
	}
	got, err := base64.RawURLEncoding.DecodeString(proof)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	return hmac.Equal(want, got)
}

func challengeMAC(priv *ecdh.PrivateKey, remotePubText, challengeID, nonceText, clientPubText string) ([]byte, error) {
	if priv == nil || challengeID == "" || nonceText == "" || clientPubText == "" {
		return nil, errRefused
	}
	remote, err := ParsePublic(remotePubText)
	if err != nil {
		return nil, err
	}
	if _, err := ParsePublic(clientPubText); err != nil {
		return nil, err
	}
	nonce, err := base64.RawURLEncoding.DecodeString(nonceText)
	if err != nil || len(nonce) == 0 {
		return nil, errRefused
	}
	shared, err := priv.ECDH(remote)
	if err != nil {
		return nil, errRefused
	}
	defer clear(shared)
	macKey, err := hkdf.Key(sha256.New, shared, nonce, popLabel, sha256.Size)
	if err != nil {
		return nil, err
	}
	defer clear(macKey)
	return proofMAC(macKey, popInput(challengeID, nonceText, clientPubText)), nil
}

func popInput(challengeID, nonceText, clientPubText string) []byte {
	out := make([]byte, 0, 6+len(challengeID)+len(nonceText)+len(clientPubText))
	out = appendPopLen(out, challengeID)
	out = appendPopLen(out, nonceText)
	out = appendPopLen(out, clientPubText)
	return out
}

func appendPopLen(dst []byte, s string) []byte {
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(s)))
	dst = append(dst, n[:]...)
	return append(dst, s...)
}
