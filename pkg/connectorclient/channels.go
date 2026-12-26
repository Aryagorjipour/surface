package connectorclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
)

// DSChannel is one Delivery Service channel record.
type DSChannel struct {
	ID         string     `json:"id"`
	Mode       string     `json:"mode"`
	Epoch      uint64     `json:"epoch"`
	Owner      string     `json:"owner"`
	Publishers []string   `json:"publishers"`
	Members    []DSMember `json:"members"`
}

// DSMember is one Delivery Service membership row.
type DSMember struct {
	Identity string `json:"identity"`
	Leaf     uint32 `json:"leaf"`
}

// DSBlob is one stored handshake or application blob.
type DSBlob struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"`
	Epoch     uint64 `json:"epoch"`
	Recipient string `json:"recipient,omitempty"`
	Sender    string `json:"sender"`
	Blob      []byte `json:"-"`
	BlobText  string `json:"blob"`
}

// PutKeyPackage publishes this identity's MLS KeyPackage.
func (c *Client) PutKeyPackage(ctx context.Context, blob []byte) error {
	if c == nil || len(blob) == 0 {
		return ErrInvalid
	}
	body, err := json.Marshal(map[string]string{"blob": encodeDSBlob(blob)})
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPut, "/ds/key-packages", body, true, "")
	return err
}

// GetKeyPackage fetches the published MLS KeyPackage for identity.
func (c *Client) GetKeyPackage(ctx context.Context, identity string) ([]byte, error) {
	if c == nil || identity == "" {
		return nil, ErrInvalid
	}
	var out struct {
		Blob string `json:"blob"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/ds/key-packages/"+url.PathEscape(identity), nil, true, &out); err != nil {
		return nil, err
	}
	return decodeDSBlob(out.Blob)
}

// CreateDSChannel registers a new group or broadcast channel.
func (c *Client) CreateDSChannel(ctx context.Context, id, mode string, publishers []string) (*DSChannel, error) {
	if c == nil || id == "" || mode == "" {
		return nil, ErrInvalid
	}
	body, err := json.Marshal(map[string]any{"id": id, "mode": mode, "publishers": publishers})
	if err != nil {
		return nil, err
	}
	var out DSChannel
	if err := c.doJSON(ctx, http.MethodPost, "/ds/channels", body, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetDSChannel returns the Delivery Service record for channel id.
func (c *Client) GetDSChannel(ctx context.Context, id string) (*DSChannel, error) {
	if c == nil || id == "" {
		return nil, ErrInvalid
	}
	var out DSChannel
	if err := c.doJSON(ctx, http.MethodGet, "/ds/channels/"+url.PathEscape(id), nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutHandshake uploads a Welcome, proposal, or Commit for channel id.
func (c *Client) PutHandshake(ctx context.Context, id string, blob []byte, recipient string) error {
	if c == nil || id == "" || len(blob) == 0 {
		return ErrInvalid
	}
	payload := map[string]string{"blob": encodeDSBlob(blob)}
	if recipient != "" {
		payload["recipient"] = recipient
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/ds/channels/"+url.PathEscape(id)+"/handshake", body, true, "")
	return err
}

// GetHandshake returns handshake blobs for channel id after cursor.
func (c *Client) GetHandshake(ctx context.Context, id string, after int64) ([]DSBlob, uint64, error) {
	if c == nil || id == "" {
		return nil, 0, ErrInvalid
	}
	path := "/ds/channels/" + url.PathEscape(id) + "/handshake?after=" + strconv.FormatInt(after, 10)
	var out struct {
		Messages []DSBlob `json:"messages"`
		Epoch    uint64   `json:"epoch"`
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, true, &out); err != nil {
		return nil, 0, err
	}
	rows, err := decodeDSBlobs(out.Messages)
	return rows, out.Epoch, err
}

// PutChannelMessage uploads one MLS application ciphertext.
func (c *Client) PutChannelMessage(ctx context.Context, id string, blob []byte) error {
	if c == nil || id == "" || len(blob) == 0 {
		return ErrInvalid
	}
	body, err := json.Marshal(map[string]string{"blob": encodeDSBlob(blob)})
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/ds/channels/"+url.PathEscape(id)+"/messages", body, true, "")
	return err
}

// GetChannelMessages returns application ciphertexts for channel id after cursor.
func (c *Client) GetChannelMessages(ctx context.Context, id string, after int64) ([]DSBlob, error) {
	if c == nil || id == "" {
		return nil, ErrInvalid
	}
	path := "/ds/channels/" + url.PathEscape(id) + "/messages?after=" + strconv.FormatInt(after, 10)
	var out struct {
		Messages []DSBlob `json:"messages"`
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, true, &out); err != nil {
		return nil, err
	}
	return decodeDSBlobs(out.Messages)
}

func encodeDSBlob(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeDSBlob(text string) ([]byte, error) {
	if text == "" {
		return nil, ErrInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(raw) == 0 {
		return nil, ErrInvalid
	}
	return raw, nil
}

func decodeDSBlobs(rows []DSBlob) ([]DSBlob, error) {
	out := make([]DSBlob, 0, len(rows))
	for _, row := range rows {
		blob, err := decodeDSBlob(row.BlobText)
		if err != nil {
			return nil, err
		}
		row.Blob = blob
		out = append(out, row)
	}
	return out, nil
}
