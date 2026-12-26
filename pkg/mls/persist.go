package mls

import (
	"bytes"
	"context"
	"crypto/ecdh"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/keypackages"
)

// KeyPackageState is the persistable private half of one unused KeyPackage.
type KeyPackageState struct {
	Raw  []byte
	Init []byte
	Enc  []byte
}

// Snapshot copies the KeyPackage and its private keys for local persistence.
func (k *KeyPackage) Snapshot() (KeyPackageState, error) {
	if k == nil || k.kp == nil || k.priv == nil {
		return KeyPackageState{}, ErrInvalid
	}
	init, err := k.priv.InitKeyBytes()
	if err != nil || len(init) == 0 {
		return KeyPackageState{}, ErrInvalid
	}
	enc, err := k.priv.EncryptionKeyBytes()
	if err != nil || len(enc) == 0 {
		return KeyPackageState{}, ErrInvalid
	}
	return KeyPackageState{
		Raw:  append([]byte(nil), k.raw...),
		Init: init,
		Enc:  enc,
	}, nil
}

// RestoreKeyPackage rebuilds a KeyPackage from a snapshot and the local identity.
func RestoreKeyPackage(id *session.Identity, snap KeyPackageState) (*KeyPackage, error) {
	identity, sign, _, err := localKeys(id)
	if err != nil {
		return nil, err
	}
	kp, err := ParseKeyPackage(snap.Raw)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(kp.LeafNode.Credential.Identity, identity) {
		return nil, ErrInvalid
	}
	init, err := ecdh.X25519().NewPrivateKey(snap.Init)
	if err != nil {
		return nil, ErrInvalid
	}
	enc, err := ecdh.X25519().NewPrivateKey(snap.Enc)
	if err != nil {
		return nil, ErrInvalid
	}
	if !bytes.Equal(init.PublicKey().Bytes(), kp.InitKey) {
		return nil, ErrInvalid
	}
	if kp.LeafNode == nil || !bytes.Equal(enc.PublicKey().Bytes(), kp.LeafNode.EncryptionKey) {
		return nil, ErrInvalid
	}
	return &KeyPackage{
		raw: append([]byte(nil), snap.Raw...),
		kp:  kp,
		priv: &keypackages.KeyPackagePrivateKeys{
			InitKey:             init,
			EncryptionKey:       enc,
			Ed25519SignatureKey: sign,
			InitKeyRaw:          append([]byte(nil), snap.Init...),
			EncryptionKeyRaw:    append([]byte(nil), snap.Enc...),
		},
	}, nil
}

// Marshal copies the MLS group state for local persistence.
// The bytes contain epoch secrets and must stay in the client data dir.
func (c *Channel) Marshal() ([]byte, error) {
	if c == nil {
		return nil, ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.removed || c.group == nil {
		return nil, ErrRemoved
	}
	return c.group.MarshalState()
}

// RestoreChannel rebuilds a channel from Marshal bytes and the local identity.
func RestoreChannel(id *session.Identity, raw []byte) (*Channel, error) {
	identity, _, sig, err := localKeys(id)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, ErrInvalid
	}
	g, err := group.UnmarshalGroupState(raw)
	if err != nil {
		return nil, err
	}
	g.SetCredentialValidator(identityValidator{})
	if err := g.SetExtensionHandlers(context.Background(), &channelHandler{}); err != nil {
		return nil, err
	}
	if err := verifyMemberBinding(g); err != nil {
		return nil, err
	}
	if _, ok := findLeaf(g, identity); !ok {
		return nil, ErrRemoved
	}
	return &Channel{
		id:       id,
		identity: identity,
		sig:      sig,
		sigPub:   sig.PublicKey(),
		group:    g,
	}, nil
}

// Removed reports whether this member has been removed from the channel.
func (c *Channel) Removed() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.removed || c.group == nil
}

// Members returns the current member identity public keys.
func (c *Channel) Members() [][]byte {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.group == nil {
		return nil
	}
	members := c.group.GetMembers()
	out := make([][]byte, 0, len(members))
	for _, member := range members {
		if member == nil || member.Credential == nil {
			continue
		}
		out = append(out, append([]byte(nil), member.Credential.Identity...))
	}
	return out
}
