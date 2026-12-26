package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/Aryagorjipour/surface/pkg/mls"
	"github.com/Aryagorjipour/surface/pkg/session"
)

const (
	channelDirName  = "surface-channels"
	channelFileName = "store.json"
	channelVersion  = 1
)

var errChannelFile = errors.New("channel store is invalid")

type channelFile struct {
	Version    int                      `json:"version"`
	KeyPackage *storedKeyPackage        `json:"key_package,omitempty"`
	Channels   map[string]storedChannel `json:"channels"`
}

type storedKeyPackage struct {
	Raw  string `json:"raw"`
	Init string `json:"init"`
	Enc  string `json:"enc"`
}

type storedChannel struct {
	Label          string          `json:"label,omitempty"`
	Mode           string          `json:"mode"`
	Group          string          `json:"group,omitempty"`
	Removed        bool            `json:"removed,omitempty"`
	HandshakeAfter int64           `json:"handshake_after"`
	MessageAfter   int64           `json:"message_after"`
	Seen           []int64         `json:"seen,omitempty"`
	Messages       []storedMessage `json:"messages,omitempty"`
}

type storedMessage struct {
	Seq    int64  `json:"seq"`
	Sender string `json:"sender"`
	Text   string `json:"text"`
}

func (a *app) channelsRootDir() string {
	if a != nil && a.channelsRoot != "" {
		return a.channelsRoot
	}
	if a != nil && a.pinsRoot != "" {
		return a.pinsRoot
	}
	return "."
}

func channelsPath(root, myKey string) (string, error) {
	if myKey == "" || myKey != filepath.Base(myKey) {
		return "", errors.New("channels")
	}
	if root == "" {
		root = "."
	}
	return filepath.Join(root, channelDirName, myKey, channelFileName), nil
}

func (a *app) loadChannelFile() (channelFile, error) {
	path, err := channelsPath(a.channelsRootDir(), a.myKey)
	if err != nil {
		return channelFile{}, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return channelFile{Version: channelVersion, Channels: map[string]storedChannel{}}, nil
	}
	if err != nil {
		return channelFile{}, err
	}
	var file channelFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return channelFile{}, errChannelFile
	}
	if file.Version != channelVersion {
		return channelFile{}, errChannelFile
	}
	if file.Channels == nil {
		file.Channels = map[string]storedChannel{}
	}
	return file, nil
}

func (a *app) saveChannelFile(file channelFile) error {
	path, err := channelsPath(a.channelsRootDir(), a.myKey)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file.Version = channelVersion
	if file.Channels == nil {
		file.Channels = map[string]storedChannel{}
	}
	raw, err := json.Marshal(file)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeAtomic0600(path, raw)
}

func encodeStoreBytes(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeStoreBytes(text string) ([]byte, error) {
	if text == "" {
		return nil, errChannelFile
	}
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(raw) == 0 {
		return nil, errChannelFile
	}
	return raw, nil
}

func storeKeyPackage(kp *mls.KeyPackage) (*storedKeyPackage, error) {
	snap, err := kp.Snapshot()
	if err != nil {
		return nil, err
	}
	return &storedKeyPackage{
		Raw:  encodeStoreBytes(snap.Raw),
		Init: encodeStoreBytes(snap.Init),
		Enc:  encodeStoreBytes(snap.Enc),
	}, nil
}

func loadKeyPackage(id *session.Identity, stored *storedKeyPackage) (*mls.KeyPackage, error) {
	if stored == nil {
		return nil, errChannelFile
	}
	raw, err := decodeStoreBytes(stored.Raw)
	if err != nil {
		return nil, err
	}
	init, err := decodeStoreBytes(stored.Init)
	if err != nil {
		return nil, err
	}
	enc, err := decodeStoreBytes(stored.Enc)
	if err != nil {
		return nil, err
	}
	return mls.RestoreKeyPackage(id, mls.KeyPackageState{Raw: raw, Init: init, Enc: enc})
}

func storeChannel(ch *mls.Channel, prev storedChannel) (storedChannel, error) {
	out := prev
	if ch == nil {
		return out, mls.ErrInvalid
	}
	if ch.Removed() {
		out.Removed = true
		out.Group = ""
		return out, nil
	}
	raw, err := ch.Marshal()
	if err != nil {
		return out, err
	}
	state, err := ch.State()
	if err != nil {
		return out, err
	}
	out.Mode = string(state.Mode)
	out.Group = encodeStoreBytes(raw)
	out.Removed = false
	return out, nil
}

func loadChannel(id *session.Identity, stored storedChannel) (*mls.Channel, error) {
	if stored.Removed || stored.Group == "" {
		return nil, mls.ErrRemoved
	}
	raw, err := decodeStoreBytes(stored.Group)
	if err != nil {
		return nil, err
	}
	return mls.RestoreChannel(id, raw)
}

func seenMessage(seen []int64, seq int64) bool {
	for _, id := range seen {
		if id == seq {
			return true
		}
	}
	return false
}
