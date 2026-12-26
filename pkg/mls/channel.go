package mls

import (
	"bytes"
	"context"
	"errors"
	"sync"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/keypackages"
)

// Handshake is one MLS commit and the Welcome for newly added members.
type Handshake struct {
	Commit  []byte
	Welcome []byte
	Epoch   uint64
}

// Channel is one local MLS group or broadcast channel.
type Channel struct {
	mu       sync.Mutex
	id       *session.Identity
	identity []byte
	sig      *ciphersuite.SignaturePrivateKey
	sigPub   *ciphersuite.SignaturePublicKey
	group    *group.Group
	pending  []*keypackages.KeyPackage
	removed  bool
}

// CreateChannel starts a one-member channel owned by id.
func CreateChannel(id *session.Identity, mode Mode, channelID []byte) (*Channel, *KeyPackage, error) {
	if mode != ModeGroup && mode != ModeBroadcast {
		return nil, nil, ErrInvalid
	}
	if len(channelID) == 0 {
		return nil, nil, ErrInvalid
	}
	identity, _, sig, err := localKeys(id)
	if err != nil {
		return nil, nil, err
	}
	kp, err := NewKeyPackage(id)
	if err != nil {
		return nil, nil, err
	}
	state := ChannelState{
		Mode:       mode,
		Admins:     [][]byte{identity},
		Publishers: [][]byte{identity},
	}
	g, err := group.NewGroup(
		group.NewGroupID(append([]byte(nil), channelID...)),
		cipherSuite,
		kp.kp,
		kp.priv,
		group.WithExtensions([]group.Extension{channelExtension(state)}),
		group.WithCredentialValidator(identityValidator{}),
		group.WithExtensionHandler(&channelHandler{}),
	)
	if err != nil {
		return nil, nil, err
	}
	return &Channel{
		id:       id,
		identity: identity,
		sig:      sig,
		sigPub:   sig.PublicKey(),
		group:    g,
	}, kp, nil
}

// JoinChannel joins a channel from a Welcome using the KeyPackage that was added.
func JoinChannel(id *session.Identity, kp *KeyPackage, welcome []byte) (*Channel, error) {
	if kp == nil || kp.kp == nil || kp.priv == nil {
		return nil, ErrInvalid
	}
	identity, _, sig, err := localKeys(id)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(kp.Identity(), identity) {
		return nil, ErrInvalid
	}
	parsed, err := unwrapWelcome(welcome)
	if err != nil {
		return nil, err
	}
	g, err := group.JoinFromWelcomeWithOptions(
		context.Background(),
		parsed,
		kp.kp,
		kp.priv,
		nil,
		group.WithJoinCredentialValidator(identityValidator{}),
		group.WithJoinExtensionHandlers(&channelHandler{}),
	)
	if err != nil {
		return nil, err
	}
	if err := verifyMemberBinding(g); err != nil {
		return nil, err
	}
	return &Channel{
		id:       id,
		identity: identity,
		sig:      sig,
		sigPub:   sig.PublicKey(),
		group:    g,
	}, nil
}

// ID is the MLS group id.
func (c *Channel) ID() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.group == nil {
		return nil
	}
	return append([]byte(nil), c.group.ID().AsSlice()...)
}

// Epoch is the current MLS epoch.
func (c *Channel) Epoch() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.group == nil {
		return 0
	}
	return c.group.Epoch().AsUint64()
}

// Identity is the local 32-byte X25519 public key.
func (c *Channel) Identity() []byte {
	if c == nil {
		return nil
	}
	return append([]byte(nil), c.identity...)
}

// State returns the authenticated channel role state.
func (c *Channel) State() (ChannelState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stateLocked()
}

// Invite stages an Add for kp. The caller must Commit to apply it.
func (c *Channel) Invite(kpBytes []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.readyAdmin(); err != nil {
		return err
	}
	kp, err := ParseKeyPackage(kpBytes)
	if err != nil {
		return err
	}
	if _, err := c.group.AddMember(kp); err != nil {
		return err
	}
	c.pending = append(c.pending, kp)
	return nil
}

// Remove stages a Remove for the member identity. The caller must Commit.
func (c *Channel) Remove(identity []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.readyAdmin(); err != nil {
		return err
	}
	leaf, ok := findLeaf(c.group, identity)
	if !ok {
		return ErrInvalid
	}
	_, err := c.group.RemoveMember(leaf)
	return err
}

// SetPublishers stages a GroupContextExtensions proposal that replaces the publisher set.
func (c *Channel) SetPublishers(publishers [][]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.readyAdmin(); err != nil {
		return err
	}
	state, err := c.stateLocked()
	if err != nil {
		return err
	}
	state.Publishers = uniqueKeys(publishers)
	if state.Mode == ModeBroadcast && len(state.Publishers) == 0 {
		return ErrInvalid
	}
	c.group.Proposals().AddProposal(group.NewGroupContextExtensionsProposal([]group.Extension{channelExtension(state)}), c.group.OwnLeafIndex())
	return nil
}

// Commit applies staged proposals and returns the handshake blobs.
func (c *Channel) Commit() (Handshake, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.readyAdmin(); err != nil {
		return Handshake{}, err
	}
	sc, err := c.group.Commit(c.sig, c.sigPub, nil)
	if err != nil {
		return Handshake{}, err
	}
	if err := c.group.MergeCommit(sc); err != nil {
		return Handshake{}, err
	}
	out := Handshake{
		Commit: wrapPublic(&framing.PublicMessage{
			Content:       sc.AuthenticatedContent().Content,
			Auth:          sc.AuthenticatedContent().Auth,
			MembershipTag: sc.MembershipTag(),
		}),
		Epoch: c.group.Epoch().AsUint64(),
	}
	if len(c.pending) > 0 {
		welcome, err := c.group.CreateWelcomeWithOpts(c.pending, c.sig, group.WithJoinerSecret(sc.JoinerSecret()), group.WithStagedCommit(sc))
		if err != nil {
			return Handshake{}, err
		}
		out.Welcome = wrapWelcome(welcome.Marshal())
		c.pending = nil
	}
	return out, nil
}

// ApplyCommit processes a Commit from another member.
func (c *Channel) ApplyCommit(raw []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.removed || c.group == nil {
		return ErrRemoved
	}
	msg, err := framing.UnmarshalMLSMessage(raw)
	if err != nil || msg == nil || msg.PublicMessage == nil {
		return ErrInvalid
	}
	if msg.PublicMessage.Content.Sender.Type != framing.SenderTypeMember {
		return ErrNotAdmin
	}
	sender := memberIdentity(c.group, msg.PublicMessage.Content.Sender.LeafIndex)
	state, err := c.stateLocked()
	if err != nil {
		return err
	}
	if !containsKey(state.Admins, sender) {
		return ErrNotAdmin
	}
	if err := c.group.ProcessPublicMessage(msg.PublicMessage); err != nil {
		if errorsIsRemoved(err) {
			c.removed = true
			c.group = nil
			return ErrRemoved
		}
		return err
	}
	if err := verifyMemberBinding(c.group); err != nil {
		return err
	}
	c.pending = nil
	return nil
}

// Send encrypts an application message. Broadcast channels refuse non-publishers.
func (c *Channel) Send(plaintext []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.removed || c.group == nil {
		return nil, ErrRemoved
	}
	if len(plaintext) == 0 {
		return nil, ErrInvalid
	}
	state, err := c.stateLocked()
	if err != nil {
		return nil, err
	}
	if state.Mode == ModeBroadcast && !containsKey(state.Publishers, c.identity) {
		return nil, ErrNotPublisher
	}
	pm, err := c.group.SendMessage(plaintext, c.sig)
	if err != nil {
		return nil, err
	}
	return wrapPrivate(pm), nil
}

// Receive decrypts an application message and enforces broadcast publishers.
// A rejected message is not returned to the caller.
func (c *Channel) Receive(raw []byte) ([]byte, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.removed || c.group == nil {
		return nil, nil, ErrRemoved
	}
	msg, err := framing.UnmarshalMLSMessage(raw)
	if err != nil || msg == nil || msg.PrivateMessage == nil {
		return nil, nil, ErrInvalid
	}
	plain, _, leaf, err := c.group.ReceiveApplicationMessage(msg.PrivateMessage)
	if err != nil {
		if errors.Is(err, framing.ErrOwnMessage) {
			return nil, c.identity, ErrOwnMessage
		}
		return nil, nil, err
	}
	sender := memberIdentity(c.group, uint32(leaf))
	if _, err := identityKey(sender); err != nil {
		return nil, nil, ErrInvalid
	}
	state, err := c.stateLocked()
	if err != nil {
		return nil, nil, err
	}
	if state.Mode == ModeBroadcast && !containsKey(state.Publishers, sender) {
		return nil, sender, ErrNotPublisher
	}
	return plain, sender, nil
}

func (c *Channel) readyAdmin() error {
	if c.removed || c.group == nil {
		return ErrRemoved
	}
	state, err := c.stateLocked()
	if err != nil {
		return err
	}
	if !containsKey(state.Admins, c.identity) {
		return ErrNotAdmin
	}
	return nil
}

func (c *Channel) stateLocked() (ChannelState, error) {
	if c.group == nil {
		return ChannelState{}, ErrRemoved
	}
	return parseChannelState(c.group.GroupContext().Extensions)
}

func verifyMemberBinding(g *group.Group) error {
	if g == nil {
		return ErrInvalid
	}
	for _, member := range g.GetMembers() {
		if member == nil || member.Credential == nil {
			return ErrInvalid
		}
		if _, err := identityKey(member.Credential.Identity); err != nil {
			return err
		}
		if len(g.MemberSigningKey(member.LeafIndex)) != 32 {
			return ErrInvalid
		}
	}
	_, err := parseChannelState(g.GroupContext().Extensions)
	return err
}

func errorsIsRemoved(err error) bool {
	return errors.Is(err, group.ErrRemovedFromGroup)
}
