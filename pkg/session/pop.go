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

const (
	popLabel        = "surface-pop-v1"
	mailboxPopLabel = "surface-mailbox-pop-v1"
)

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
		return nil, ErrRefused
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
		return nil, ErrRefused
	}
	shared, err := priv.ECDH(remote)
	if err != nil {
		return nil, ErrRefused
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

// ProveMailboxChallenge returns the HMAC proof that the caller holds mailboxPriv.
func ProveMailboxChallenge(mailboxPriv *ecdh.PrivateKey, serverPubText, challengeID, nonceText, clientPubText, mailboxKeyText string) (string, error) {
	mac, err := mailboxChallengeMAC(mailboxPriv, serverPubText, challengeID, nonceText, clientPubText, mailboxKeyText)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(mac), nil
}

// CheckMailboxChallenge reports whether mailboxProof matches the mailbox key.
func CheckMailboxChallenge(serverPriv *ecdh.PrivateKey, mailboxPub *ecdh.PublicKey, challengeID, nonceText, clientPubText, mailboxKeyText, proof string) bool {
	if serverPriv == nil || mailboxPub == nil {
		return false
	}
	want, err := mailboxChallengeMACPub(serverPriv, mailboxPub, challengeID, nonceText, clientPubText, mailboxKeyText)
	if err != nil {
		return false
	}
	got, err := base64.RawURLEncoding.DecodeString(proof)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	return hmac.Equal(want, got)
}

func mailboxChallengeMAC(priv *ecdh.PrivateKey, serverPubText, challengeID, nonceText, clientPubText, mailboxKeyText string) ([]byte, error) {
	if priv == nil {
		return nil, ErrRefused
	}
	serverPub, err := ParsePublic(serverPubText)
	if err != nil {
		return nil, err
	}
	return mailboxMAC(priv, serverPub, challengeID, nonceText, clientPubText, mailboxKeyText)
}

func mailboxChallengeMACPub(serverPriv *ecdh.PrivateKey, mailboxPub *ecdh.PublicKey, challengeID, nonceText, clientPubText, mailboxKeyText string) ([]byte, error) {
	return mailboxMAC(serverPriv, mailboxPub, challengeID, nonceText, clientPubText, mailboxKeyText)
}

func mailboxMAC(priv *ecdh.PrivateKey, remote *ecdh.PublicKey, challengeID, nonceText, clientPubText, mailboxKeyText string) ([]byte, error) {
	if priv == nil || remote == nil || challengeID == "" || nonceText == "" || clientPubText == "" || mailboxKeyText == "" {
		return nil, ErrRefused
	}
	if _, err := ParsePublic(clientPubText); err != nil {
		return nil, err
	}
	nonce, err := base64.RawURLEncoding.DecodeString(nonceText)
	if err != nil || len(nonce) == 0 {
		return nil, ErrRefused
	}
	shared, err := priv.ECDH(remote)
	if err != nil {
		return nil, ErrRefused
	}
	defer clear(shared)
	macKey, err := hkdf.Key(sha256.New, shared, nonce, mailboxPopLabel, sha256.Size)
	if err != nil {
		return nil, err
	}
	defer clear(macKey)
	in := popInput(challengeID, nonceText, clientPubText)
	in = appendPopLen(in, mailboxKeyText)
	return proofMAC(macKey, in), nil
}

func appendPopLen(dst []byte, s string) []byte {
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(s)))
	dst = append(dst, n[:]...)
	return append(dst, s...)
}
