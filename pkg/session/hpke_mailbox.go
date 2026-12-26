package session

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
)

const (
	mailboxHybridVersion = 1
	mailboxHybridInfo    = "surface-mailbox-hpke-v1"
	mailboxX25519Size    = 32
	mailboxMLKEMSize     = mlkem.EncapsulationKeySize1024
)

// MailboxHybridPublic is a recipient mailbox key: X25519 plus ML-KEM-1024.
type MailboxHybridPublic struct {
	X25519 []byte
	MLKEM  []byte
}

// MailboxHybridPrivate is the matching private mailbox key.
type MailboxHybridPrivate struct {
	x25519 *ecdh.PrivateKey
	mlkem  *mlkem.DecapsulationKey1024
}

// MailboxHybridPrivateFromKeys rebuilds a hybrid mailbox private key from existing halves.
func MailboxHybridPrivateFromKeys(x25519 *ecdh.PrivateKey, dk *mlkem.DecapsulationKey1024) (*MailboxHybridPrivate, error) {
	if x25519 == nil || dk == nil {
		return nil, ErrRefused
	}
	return &MailboxHybridPrivate{x25519: x25519, mlkem: dk}, nil
}

// GenerateMailboxHybridKey returns a fresh hybrid mailbox key pair.
func GenerateMailboxHybridKey() (*MailboxHybridPrivate, error) {
	xpriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	return &MailboxHybridPrivate{x25519: xpriv, mlkem: dk}, nil
}

// Public returns the hybrid mailbox public key.
func (k *MailboxHybridPrivate) Public() MailboxHybridPublic {
	if k == nil || k.x25519 == nil || k.mlkem == nil {
		return MailboxHybridPublic{}
	}
	return MailboxHybridPublic{
		X25519: append([]byte(nil), k.x25519.PublicKey().Bytes()...),
		MLKEM:  append([]byte(nil), k.mlkem.EncapsulationKey().Bytes()...),
	}
}

// SealMailboxHybrid seals plaintext to a hybrid mailbox public key.
// Opening requires both the X25519 private key and the ML-KEM-1024
// decapsulation key. Go 1.27 crypto/hpke has no MLKEM1024-X25519 KEM, so
// this nests ML-KEM-1024 HPKE inside X25519 HPKE. info binds the protocol
// label and both recipient public keys; aad is authenticated by both layers.
func SealMailboxHybrid(recipient MailboxHybridPublic, plaintext, aad []byte) ([]byte, error) {
	info, pqPub, xPub, err := mailboxHybridSuite(recipient)
	if err != nil {
		return nil, err
	}
	inner, err := hpkeSeal(pqPub, info, aad, plaintext)
	if err != nil {
		return nil, err
	}
	outer, err := hpkeSeal(xPub, info, aad, inner)
	clear(inner)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+len(outer))
	out = append(out, mailboxHybridVersion)
	out = append(out, outer...)
	return out, nil
}

// OpenMailboxHybrid opens a blob produced by [SealMailboxHybrid].
func OpenMailboxHybrid(recipient *MailboxHybridPrivate, ciphertext, aad []byte) ([]byte, error) {
	if recipient == nil || recipient.x25519 == nil || recipient.mlkem == nil {
		return nil, ErrRefused
	}
	if len(ciphertext) < 2 || ciphertext[0] != mailboxHybridVersion {
		return nil, ErrRefused
	}
	info, _, _, err := mailboxHybridSuite(recipient.Public())
	if err != nil {
		return nil, err
	}
	xPriv, err := hpke.NewDHKEMPrivateKey(recipient.x25519)
	if err != nil {
		return nil, ErrRefused
	}
	inner, err := hpkeOpen(xPriv, mailboxX25519Size, info, aad, ciphertext[1:])
	if err != nil {
		return nil, ErrRefused
	}
	defer clear(inner)
	pqPriv, err := hpke.NewMLKEMPrivateKey(recipient.mlkem)
	if err != nil {
		return nil, ErrRefused
	}
	plain, err := hpkeOpen(pqPriv, mlkem.CiphertextSize1024, info, aad, inner)
	if err != nil {
		return nil, ErrRefused
	}
	return plain, nil
}

func mailboxHybridSuite(recipient MailboxHybridPublic) (info []byte, pqPub, xPub hpke.PublicKey, err error) {
	if err := checkX25519(recipient.X25519); err != nil {
		return nil, nil, nil, err
	}
	if len(recipient.MLKEM) != mailboxMLKEMSize {
		return nil, nil, nil, ErrInvalidPQPreKey
	}
	ek, err := mlkem.NewEncapsulationKey1024(recipient.MLKEM)
	if err != nil {
		return nil, nil, nil, ErrInvalidPQPreKey
	}
	pqPub, err = hpke.NewMLKEMPublicKey(ek)
	if err != nil {
		return nil, nil, nil, ErrRefused
	}
	xRaw, err := ecdh.X25519().NewPublicKey(recipient.X25519)
	if err != nil {
		return nil, nil, nil, ErrRefused
	}
	xPub, err = hpke.NewDHKEMPublicKey(xRaw)
	if err != nil {
		return nil, nil, nil, ErrRefused
	}
	info = make([]byte, 0, len(mailboxHybridInfo)+mailboxX25519Size+mailboxMLKEMSize)
	info = append(info, mailboxHybridInfo...)
	info = append(info, recipient.X25519...)
	info = append(info, recipient.MLKEM...)
	return info, pqPub, xPub, nil
}

func hpkeSeal(pk hpke.PublicKey, info, aad, plaintext []byte) ([]byte, error) {
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, err
	}
	ct, err := sender.Seal(aad, plaintext)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(enc)+len(ct))
	out = append(out, enc...)
	out = append(out, ct...)
	return out, nil
}

func hpkeOpen(k hpke.PrivateKey, encSize int, info, aad, blob []byte) ([]byte, error) {
	if len(blob) < encSize {
		return nil, ErrRefused
	}
	recipient, err := hpke.NewRecipient(blob[:encSize], k, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, err
	}
	return recipient.Open(aad, blob[encSize:])
}
