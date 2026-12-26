package mls

import (
	"encoding/base64"

	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/keypackages"
)

func encodePublic(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func wrapKeyPackage(kp []byte) []byte {
	return (&framing.MLSMessage{KeyPackage: kp}).Marshal()
}

func wrapWelcome(welcome []byte) []byte {
	return (&framing.MLSMessage{Welcome: welcome}).Marshal()
}

func wrapPublic(pm *framing.PublicMessage) []byte {
	return framing.NewMLSMessagePublic(pm).Marshal()
}

func wrapPrivate(pm *framing.PrivateMessage) []byte {
	return framing.NewMLSMessagePrivate(pm).Marshal()
}

func unwrapKeyPackage(raw []byte) (*keypackages.KeyPackage, error) {
	msg, err := framing.UnmarshalMLSMessage(raw)
	if err != nil || msg == nil || len(msg.KeyPackage) == 0 {
		return nil, ErrInvalid
	}
	kp, err := keypackages.UnmarshalKeyPackage(msg.KeyPackage)
	if err != nil {
		return nil, ErrInvalid
	}
	return kp, nil
}

func unwrapWelcome(raw []byte) (*group.Welcome, error) {
	msg, err := framing.UnmarshalMLSMessage(raw)
	if err != nil || msg == nil || len(msg.Welcome) == 0 {
		return nil, ErrInvalid
	}
	welcome, err := group.UnmarshalWelcome(msg.Welcome)
	if err != nil {
		return nil, ErrInvalid
	}
	return welcome, nil
}

// Kind names an MLS blob the Delivery Service stores.
type Kind string

const (
	KindKeyPackage  Kind = "key_package"
	KindWelcome     Kind = "welcome"
	KindCommit      Kind = "commit"
	KindProposal    Kind = "proposal"
	KindApplication Kind = "application"
)

// Inspection is the public MLS header of a stored blob. It never includes plaintext.
type Inspection struct {
	Kind    Kind
	GroupID []byte
	Epoch   uint64
}

// Inspect parses an MLSMessage and returns its kind, group id, and epoch.
// Application plaintext is not recovered.
func Inspect(raw []byte) (Inspection, error) {
	if len(raw) == 0 {
		return Inspection{}, ErrPlaintext
	}
	msg, err := framing.UnmarshalMLSMessage(raw)
	if err != nil || msg == nil {
		return Inspection{}, ErrPlaintext
	}
	switch msg.WireFormat() {
	case framing.WireFormatKeyPackage:
		if _, err := ParseKeyPackage(raw); err != nil {
			return Inspection{}, ErrPlaintext
		}
		return Inspection{Kind: KindKeyPackage}, nil
	case framing.WireFormatWelcome:
		if _, err := unwrapWelcome(raw); err != nil {
			return Inspection{}, ErrPlaintext
		}
		return Inspection{Kind: KindWelcome}, nil
	case framing.WireFormatPublicMessage:
		if msg.PublicMessage == nil {
			return Inspection{}, ErrPlaintext
		}
		kind, err := publicKind(msg.PublicMessage)
		if err != nil {
			return Inspection{}, err
		}
		return Inspection{
			Kind:    kind,
			GroupID: append([]byte(nil), msg.PublicMessage.Content.GroupID...),
			Epoch:   msg.PublicMessage.Content.Epoch,
		}, nil
	case framing.WireFormatPrivateMessage:
		if msg.PrivateMessage == nil {
			return Inspection{}, ErrPlaintext
		}
		var kind Kind
		switch msg.PrivateMessage.ContentType {
		case framing.ContentTypeProposal:
			kind = KindProposal
		case framing.ContentTypeCommit:
			kind = KindCommit
		case framing.ContentTypeApplication:
			kind = KindApplication
		default:
			return Inspection{}, ErrPlaintext
		}
		return Inspection{
			Kind:    kind,
			GroupID: append([]byte(nil), msg.PrivateMessage.GroupID...),
			Epoch:   msg.PrivateMessage.Epoch,
		}, nil
	default:
		return Inspection{}, ErrPlaintext
	}
}

func publicKind(pm *framing.PublicMessage) (Kind, error) {
	switch pm.Content.ContentType() {
	case framing.ContentTypeProposal:
		return KindProposal, nil
	case framing.ContentTypeCommit:
		return KindCommit, nil
	default:
		return "", ErrPlaintext
	}
}

// PublicCommit is a parsed public MLS Commit. The Delivery Service uses it to
// track membership and broadcast publishers without decrypting application data.
type PublicCommit struct {
	GroupID    []byte
	Epoch      uint64
	Adds       [][]byte
	Removes    []uint32
	Publishers [][]byte
	HasRoles   bool
}

// ParsePublicCommit reads Add, Remove, and channel-role proposals from a public Commit.
func ParsePublicCommit(raw []byte) (PublicCommit, error) {
	msg, err := framing.UnmarshalMLSMessage(raw)
	if err != nil || msg == nil || msg.PublicMessage == nil {
		return PublicCommit{}, ErrInvalid
	}
	data, ok := msg.PublicMessage.Content.CommitData()
	if !ok {
		return PublicCommit{}, ErrInvalid
	}
	commit, err := group.UnmarshalCommit(data)
	if err != nil {
		return PublicCommit{}, ErrInvalid
	}
	out := PublicCommit{
		GroupID: append([]byte(nil), msg.PublicMessage.Content.GroupID...),
		Epoch:   msg.PublicMessage.Content.Epoch,
	}
	for _, item := range commit.Proposals {
		if item.Proposal == nil {
			continue
		}
		switch item.Proposal.Type {
		case group.ProposalTypeAdd:
			if item.Proposal.Add == nil || item.Proposal.Add.KeyPackage == nil || item.Proposal.Add.KeyPackage.LeafNode == nil || item.Proposal.Add.KeyPackage.LeafNode.Credential == nil {
				return PublicCommit{}, ErrInvalid
			}
			id, err := identityKey(item.Proposal.Add.KeyPackage.LeafNode.Credential.Identity)
			if err != nil {
				return PublicCommit{}, err
			}
			out.Adds = append(out.Adds, id)
		case group.ProposalTypeRemove:
			if item.Proposal.Remove == nil {
				return PublicCommit{}, ErrInvalid
			}
			out.Removes = append(out.Removes, uint32(item.Proposal.Remove.Removed))
		case group.ProposalTypeGroupContextExtensions:
			if item.Proposal.GroupContextExtensions == nil {
				return PublicCommit{}, ErrInvalid
			}
			state, err := parseChannelState(item.Proposal.GroupContextExtensions.Extensions)
			if err != nil {
				return PublicCommit{}, err
			}
			out.Publishers = state.Publishers
			out.HasRoles = true
		}
	}
	return out, nil
}
