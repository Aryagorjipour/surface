package mls

import (
	"bytes"
	"context"
	"encoding/binary"
	"sort"

	"github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/group"
)

// ChannelExtensionType is the private-use GroupContext extension for Surface channels.
const ChannelExtensionType extensions.ExtensionType = 0xF007

// Mode is the shared-channel posting rule.
type Mode string

const (
	// ModeGroup lets every member post.
	ModeGroup Mode = "group"
	// ModeBroadcast lets only designated publishers post.
	ModeBroadcast Mode = "broadcast"
)

const (
	modeGroup     byte = 1
	modeBroadcast byte = 2
	stateVersion  byte = 1
)

// ChannelState is the authenticated role state carried in the MLS GroupContext.
type ChannelState struct {
	Mode       Mode
	Admins     [][]byte
	Publishers [][]byte
}

type channelHandler struct {
	state ChannelState
}

func (h *channelHandler) Type() extensions.ExtensionType { return ChannelExtensionType }

func (h *channelHandler) Marshal() []byte {
	return marshalChannelState(h.state)
}

func (h *channelHandler) Unmarshal(data []byte) error {
	state, err := unmarshalChannelState(data)
	if err != nil {
		return err
	}
	h.state = state
	return nil
}

func (h *channelHandler) Validate(_ context.Context, gc *group.GroupContext) error {
	if gc == nil {
		return ErrInvalid
	}
	_, err := parseChannelState(gc.Extensions)
	return err
}

func marshalChannelState(state ChannelState) []byte {
	mode := modeGroup
	if state.Mode == ModeBroadcast {
		mode = modeBroadcast
	}
	admins := uniqueKeys(state.Admins)
	publishers := uniqueKeys(state.Publishers)
	var buf bytes.Buffer
	buf.WriteByte(stateVersion)
	buf.WriteByte(mode)
	writeKeyList(&buf, admins)
	writeKeyList(&buf, publishers)
	return buf.Bytes()
}

func unmarshalChannelState(data []byte) (ChannelState, error) {
	if len(data) < 4 || data[0] != stateVersion {
		return ChannelState{}, ErrInvalid
	}
	var mode Mode
	switch data[1] {
	case modeGroup:
		mode = ModeGroup
	case modeBroadcast:
		mode = ModeBroadcast
	default:
		return ChannelState{}, ErrInvalid
	}
	admins, rest, err := readKeyList(data[2:])
	if err != nil {
		return ChannelState{}, err
	}
	publishers, rest, err := readKeyList(rest)
	if err != nil || len(rest) != 0 {
		return ChannelState{}, ErrInvalid
	}
	if len(admins) == 0 {
		return ChannelState{}, ErrInvalid
	}
	if mode == ModeBroadcast && len(publishers) == 0 {
		return ChannelState{}, ErrInvalid
	}
	return ChannelState{Mode: mode, Admins: admins, Publishers: publishers}, nil
}

func parseChannelState(exts []group.Extension) (ChannelState, error) {
	for _, ext := range exts {
		if ext.Type == ChannelExtensionType {
			return unmarshalChannelState(ext.Data)
		}
	}
	return ChannelState{}, ErrInvalid
}

func channelExtension(state ChannelState) group.Extension {
	return group.Extension{Type: ChannelExtensionType, Data: marshalChannelState(state)}
}

func writeKeyList(buf *bytes.Buffer, keys [][]byte) {
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(keys)))
	buf.Write(n[:])
	for _, key := range keys {
		buf.Write(key)
	}
}

func readKeyList(data []byte) ([][]byte, []byte, error) {
	if len(data) < 2 {
		return nil, nil, ErrInvalid
	}
	n := int(binary.BigEndian.Uint16(data[:2]))
	data = data[2:]
	if n < 0 || len(data) < n*32 {
		return nil, nil, ErrInvalid
	}
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		key, err := identityKey(data[:32])
		if err != nil {
			return nil, nil, err
		}
		out = append(out, key)
		data = data[32:]
	}
	return uniqueKeys(out), data, nil
}

func uniqueKeys(keys [][]byte) [][]byte {
	seen := make(map[string][]byte, len(keys))
	for _, key := range keys {
		if parsed, err := identityKey(key); err == nil {
			seen[string(parsed)] = parsed
		}
	}
	out := make([][]byte, 0, len(seen))
	for _, key := range seen {
		out = append(out, key)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out
}

func containsKey(keys [][]byte, want []byte) bool {
	for _, key := range keys {
		if bytes.Equal(key, want) {
			return true
		}
	}
	return false
}
