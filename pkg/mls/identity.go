package mls

import (
	"bytes"
	"context"
	"crypto/ed25519"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/keypackages"
)

const cipherSuite = ciphersuite.MLS128DHKEMX25519

// CipherSuiteName is the RFC 9420 suite used by Surface shared channels.
const CipherSuiteName = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"

type identityValidator struct{}

func (identityValidator) ValidateCredential(_ context.Context, cred *credentials.Credential) error {
	if cred == nil || cred.CredentialType != credentials.BasicCredential {
		return ErrInvalid
	}
	if _, err := identityKey(cred.Identity); err != nil {
		return err
	}
	return nil
}

func identityKey(raw []byte) ([]byte, error) {
	if len(raw) != 32 {
		return nil, ErrInvalid
	}
	text := sessionPublicText(raw)
	if !session.ValidPublic(text) {
		return nil, ErrInvalid
	}
	return append([]byte(nil), raw...), nil
}

func sessionPublicText(raw []byte) string {
	return encodePublic(raw)
}

func localKeys(id *session.Identity) (identity []byte, sign ed25519.PrivateKey, sig *ciphersuite.SignaturePrivateKey, err error) {
	if id == nil {
		return nil, nil, nil, ErrInvalid
	}
	identity = id.PublicKey()
	sign = id.SignPrivateKey()
	if _, err := identityKey(identity); err != nil || len(sign) != ed25519.PrivateKeySize {
		return nil, nil, nil, ErrInvalid
	}
	if !bytes.Equal(sign.Public().(ed25519.PublicKey), id.SignPublicKey()) {
		return nil, nil, nil, ErrInvalid
	}
	return identity, sign, ciphersuite.NewEd25519SignaturePrivateKey(sign), nil
}

func credentialFor(id *session.Identity) (*credentials.CredentialWithKey, error) {
	identity, sign, _, err := localKeys(id)
	if err != nil {
		return nil, err
	}
	return &credentials.CredentialWithKey{
		Credential:        credentials.NewBasicCredential(identity),
		Ed25519PrivateKey: sign,
		SignatureKeyBytes: append([]byte(nil), id.SignPublicKey()...),
	}, nil
}

// KeyPackage is one unused MLS KeyPackage bound to a Surface identity.
type KeyPackage struct {
	raw  []byte
	kp   *keypackages.KeyPackage
	priv *keypackages.KeyPackagePrivateKeys
}

// NewKeyPackage builds a KeyPackage whose credential identity is the X25519
// public key and whose signature key is the Ed25519 identity signing key.
func NewKeyPackage(id *session.Identity) (*KeyPackage, error) {
	cred, err := credentialFor(id)
	if err != nil {
		return nil, err
	}
	kp, priv, err := keypackages.Generate(cred, cipherSuite)
	if err != nil {
		return nil, err
	}
	return &KeyPackage{raw: wrapKeyPackage(kp.Marshal()), kp: kp, priv: priv}, nil
}

// Bytes is the MLSMessage encoding of the KeyPackage.
func (k *KeyPackage) Bytes() []byte {
	if k == nil {
		return nil
	}
	return append([]byte(nil), k.raw...)
}

// Identity is the 32-byte X25519 public key bound to this KeyPackage.
func (k *KeyPackage) Identity() []byte {
	if k == nil || k.kp == nil || k.kp.LeafNode == nil || k.kp.LeafNode.Credential == nil {
		return nil
	}
	return append([]byte(nil), k.kp.LeafNode.Credential.Identity...)
}

// ParseKeyPackage decodes a KeyPackage and checks the Surface identity binding.
func ParseKeyPackage(raw []byte) (*keypackages.KeyPackage, error) {
	kp, err := unwrapKeyPackage(raw)
	if err != nil {
		return nil, err
	}
	if kp.CipherSuite != cipherSuite || kp.LeafNode == nil || kp.LeafNode.Credential == nil {
		return nil, ErrInvalid
	}
	if err := (identityValidator{}).ValidateCredential(context.Background(), kp.LeafNode.Credential); err != nil {
		return nil, err
	}
	if len(kp.LeafNode.SignatureKeyBytes) != ed25519.PublicKeySize {
		return nil, ErrInvalid
	}
	return kp, nil
}

func memberIdentity(g *group.Group, leaf uint32) []byte {
	if g == nil {
		return nil
	}
	member, ok := g.GetMember(group.LeafNodeIndex(leaf))
	if !ok || member == nil || member.Credential == nil {
		return nil
	}
	return append([]byte(nil), member.Credential.Identity...)
}

func findLeaf(g *group.Group, identity []byte) (group.LeafNodeIndex, bool) {
	if g == nil {
		return 0, false
	}
	for _, member := range g.GetMembers() {
		if member != nil && member.Credential != nil && bytes.Equal(member.Credential.Identity, identity) {
			return member.LeafIndex, true
		}
	}
	return 0, false
}
