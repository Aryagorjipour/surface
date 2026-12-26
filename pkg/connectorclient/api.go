package connectorclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Aryagorjipour/surface/pkg/mailboxclient"
)

// Peer is one connector peer record.
// Key and Identity are unpadded base64url X25519 identity public keys.
type Peer struct {
	// Key is the peer identifier.
	Key string `json:"key"`
	// Address is the peer listen address.
	Address string `json:"address"`
	// State is the last registered presence, such as available or busy.
	State string `json:"state"`
	// Identity is the peer identity public key.
	Identity string `json:"identity"`
}

// ConnectResult is the connector reply to Connect.
type ConnectResult struct {
	// RequestID is the connect request id.
	RequestID string `json:"request_id"`
	// Status is pending when the request is waiting for a decision.
	Status string `json:"status"`
}

// Request is one connect request as returned by the connector.
type Request struct {
	// RequestID is the connect request id.
	RequestID string `json:"request_id"`
	// FromKey is the caller identity public key.
	FromKey string `json:"from_key"`
	// FromAddress is the caller listen address.
	FromAddress string `json:"from_address"`
	// FromIdentity is the caller identity public key.
	FromIdentity string `json:"from_identity"`
	// ToKey is the target identity public key.
	ToKey string `json:"to_key"`
	// ToIdentity is the target identity public key.
	ToIdentity string `json:"to_identity"`
	// Status is pending, accepted, or rejected.
	Status string `json:"status"`
	// Created is the request creation time.
	Created time.Time `json:"created"`
	// FromOrigin is the remote connector origin for a federated request.
	FromOrigin string `json:"from_origin,omitempty"`
}

// Register upserts this identity at address with state.
// state is typically available or busy.
func (c *Client) Register(ctx context.Context, address, state string) error {
	if c == nil || state == "" {
		return ErrInvalid
	}
	token, err := c.Session(ctx)
	if err != nil {
		return err
	}
	if err := c.registerOnce(ctx, address, state, token); err == nil {
		return nil
	} else if !errors.Is(err, ErrUnauthorized) && !errors.Is(err, ErrForbidden) {
		return err
	}
	token, err = c.RefreshSession(ctx)
	if err != nil {
		return err
	}
	return c.registerOnce(ctx, address, state, token)
}

func (c *Client) registerOnce(ctx context.Context, address, state, token string) error {
	key := c.PublicKey()
	body := map[string]string{
		"key":           key,
		"address":       address,
		"state":         state,
		"identity":      key,
		"session_token": token,
	}
	c.mu.Lock()
	mailbox := c.mailbox
	c.mu.Unlock()
	if mailbox != nil {
		if pub := mailbox.MailboxPublic(); pub != "" {
			body["mailbox_key"] = pub
		}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/peers", raw, true, "")
	return err
}

// Lookup returns the peer record for key.
// key is an unpadded base64url identity public key, or a remote
// `<pubkey>@<connector-url>` address. A remote lookup is forwarded by the
// local connector. The returned identity key must match the address pubkey.
func (c *Client) Lookup(ctx context.Context, key string) (*Peer, error) {
	if c == nil || key == "" {
		return nil, ErrInvalid
	}
	if remote, err := ParseRemoteAddr(key); err == nil {
		return c.lookupRemote(ctx, remote)
	}
	var peer Peer
	if err := c.doJSON(ctx, http.MethodGet, "/peers/"+url.PathEscape(key), nil, true, &peer); err != nil {
		return nil, err
	}
	return &peer, nil
}

func (c *Client) lookupRemote(ctx context.Context, remote RemotePeer) (*Peer, error) {
	var peer Peer
	path := "/remote/lookup?peer=" + url.QueryEscape(remote.Address())
	if err := c.doJSON(ctx, http.MethodGet, path, nil, true, &peer); err != nil {
		return nil, err
	}
	if peer.Identity != remote.PubKey || (peer.Key != "" && peer.Key != remote.PubKey) {
		return nil, ErrIdentityMismatch
	}
	peer.Key = remote.PubKey
	peer.Identity = remote.PubKey
	return &peer, nil
}

// Pending returns connect requests waiting for key.
func (c *Client) Pending(ctx context.Context, key string) ([]Request, error) {
	if c == nil || key == "" {
		return nil, ErrInvalid
	}
	var reqs []Request
	path := "/pending?key=" + url.QueryEscape(key)
	if err := c.doJSON(ctx, http.MethodGet, path, nil, true, &reqs); err != nil {
		return nil, err
	}
	return reqs, nil
}

// Connect creates a connect request from fromKey at fromAddress to toKey.
// toKey may be a local public key or a remote `<pubkey>@<connector-url>` address.
func (c *Client) Connect(ctx context.Context, fromKey, toKey, fromAddress string) (*ConnectResult, error) {
	if c == nil || fromKey == "" || toKey == "" || fromAddress == "" {
		return nil, ErrInvalid
	}
	if remote, err := ParseRemoteAddr(toKey); err == nil {
		toKey = remote.Address()
	}
	body, err := json.Marshal(map[string]string{
		"from_key": fromKey, "to_key": toKey, "from_address": fromAddress,
	})
	if err != nil {
		return nil, err
	}
	var out ConnectResult
	if err := c.doJSON(ctx, http.MethodPost, "/connect", body, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Accept accepts request id. The caller must be the target identity.
func (c *Client) Accept(ctx context.Context, id string) error {
	return c.decide(ctx, id, "accept")
}

// Reject rejects request id. The caller must be the target identity.
func (c *Client) Reject(ctx context.Context, id string) error {
	return c.decide(ctx, id, "reject")
}

func (c *Client) decide(ctx context.Context, id, action string) error {
	if c == nil || id == "" {
		return ErrInvalid
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/requests/"+url.PathEscape(id)+"/"+action, nil, true, &body); err != nil {
		return err
	}
	if action == "accept" && body.Status != "accepted" {
		return ErrConflict
	}
	return nil
}

// GetRequest returns the connect request for id.
func (c *Client) GetRequest(ctx context.Context, id string) (*Request, error) {
	if c == nil || id == "" {
		return nil, ErrInvalid
	}
	var req Request
	if err := c.doJSON(ctx, http.MethodGet, "/requests/"+url.PathEscape(id), nil, true, &req); err != nil {
		return nil, err
	}
	return &req, nil
}

// RelayCredentials is a short-lived TURN REST credential bound to this identity.
type RelayCredentials struct {
	// Username is the TURN REST username, "<unix_expiry>:<pubkey>".
	Username string `json:"username"`
	// Password is base64(HMAC-SHA1(secret, username)).
	Password string `json:"password"`
	// TTLSeconds is the credential lifetime in seconds.
	TTLSeconds int64 `json:"ttl_seconds"`
	// URLs are the TURN server URLs.
	URLs []string `json:"urls"`
	// Realm is the TURN realm.
	Realm string `json:"realm"`
}

// RelayCredentials requests short-lived TURN credentials for this identity.
func (c *Client) RelayCredentials(ctx context.Context) (*RelayCredentials, error) {
	if c == nil {
		return nil, ErrInvalid
	}
	raw, err := c.do(ctx, http.MethodPost, "/relay/credentials", nil, true, "")
	if err != nil {
		switch {
		case errors.Is(err, ErrForbidden):
			return nil, ErrRelayNotEntitled
		case errors.Is(err, ErrNotFound), errors.Is(err, ErrUnavailable):
			if relayNotConfigured(raw) {
				return nil, ErrRelayNotConfigured
			}
			return nil, err
		default:
			return nil, err
		}
	}
	var out RelayCredentials
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out.Username == "" || out.Password == "" {
		return nil, ErrUnavailable
	}
	return &out, nil
}

func relayNotConfigured(raw []byte) bool {
	return strings.Contains(string(raw), "relay credential issuance is not configured")
}

// ICESignal is one peer's ICE credentials and candidates for a request.
type ICESignal struct {
	// Ufrag is the ICE username fragment.
	Ufrag string `json:"ufrag"`
	// Pwd is the ICE password.
	Pwd string `json:"pwd"`
	// Candidates are marshaled ICE candidates.
	Candidates []string `json:"candidates"`
}

// PostICESignal posts this identity's ICE credentials and candidates for request id.
func (c *Client) PostICESignal(ctx context.Context, id string, signal ICESignal) error {
	if c == nil || id == "" {
		return ErrInvalid
	}
	if signal.Candidates == nil {
		signal.Candidates = []string{}
	}
	body, err := json.Marshal(signal)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/requests/"+url.PathEscape(id)+"/ice", body, true, "")
	return err
}

// GetICESignal returns the other request party's ICE credentials and candidates.
func (c *Client) GetICESignal(ctx context.Context, id string) (*ICESignal, error) {
	if c == nil || id == "" {
		return nil, ErrInvalid
	}
	var out ICESignal
	if err := c.doJSON(ctx, http.MethodGet, "/requests/"+url.PathEscape(id)+"/ice", nil, true, &out); err != nil {
		return nil, err
	}
	if out.Candidates == nil {
		out.Candidates = []string{}
	}
	return &out, nil
}

// PunchTicket posts ticket for request id and returns the observed peer address.
// An empty peer means the connector has not yet seen the other ticket.
func (c *Client) PunchTicket(ctx context.Context, id, ticket string) (string, error) {
	if c == nil || id == "" || ticket == "" {
		return "", ErrInvalid
	}
	body, err := json.Marshal(map[string]string{"ticket": ticket})
	if err != nil {
		return "", err
	}
	var out struct {
		Peer string `json:"peer"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/requests/"+url.PathEscape(id)+"/punch", body, true, &out); err != nil {
		return "", err
	}
	return out.Peer, nil
}

// PunchDone tells the connector that punch traversal for id has finished.
func (c *Client) PunchDone(ctx context.Context, id string) error {
	if c == nil || id == "" {
		return ErrInvalid
	}
	_, err := c.do(ctx, http.MethodPost, "/requests/"+url.PathEscape(id)+"/punch", []byte(`{"done":true}`), true, "")
	return err
}

// MailboxPut stages payload for drop id.
func (c *Client) MailboxPut(ctx context.Context, id string, payload []byte, mailboxKey string) error {
	if c == nil || id == "" || len(payload) == 0 {
		return ErrInvalid
	}
	_, err := c.do(ctx, http.MethodPut, "/mailbox/"+url.PathEscape(id), payload, true, mailboxKey)
	return err
}

// MailboxPull returns the raw JSON pull body for slot.
func (c *Client) MailboxPull(ctx context.Context, slot, mailboxKey string) ([]byte, error) {
	if c == nil || slot == "" {
		return nil, ErrInvalid
	}
	return c.do(ctx, http.MethodGet, "/mailbox/"+url.PathEscape(slot), nil, true, mailboxKey)
}

// MailboxDelete removes drop id.
func (c *Client) MailboxDelete(ctx context.Context, id, mailboxKey string) error {
	if c == nil || id == "" {
		return ErrInvalid
	}
	_, err := c.do(ctx, http.MethodDelete, "/mailbox/"+url.PathEscape(id), nil, true, mailboxKey)
	return err
}

type mailboxRemote struct {
	client *Client
	key    string
}

// MailboxRemote returns a mailboxclient.Remote that stages, pulls, and deletes
// through this client. mailboxKey is sent as X-Surface-Mailbox-Key.
func (c *Client) MailboxRemote(mailboxKey string) mailboxclient.Remote {
	return mailboxRemote{client: c, key: mailboxKey}
}

func (m mailboxRemote) Put(ctx context.Context, id mailboxclient.DropID, payload []byte) error {
	if m.client == nil {
		return ErrInvalid
	}
	return mapMailboxErr(m.client.MailboxPut(ctx, id.String(), payload, m.key))
}

func (m mailboxRemote) Pull(ctx context.Context, slot mailboxclient.Slot) ([]mailboxclient.Stored, error) {
	if m.client == nil {
		return nil, ErrInvalid
	}
	raw, err := m.client.MailboxPull(ctx, slot.String(), m.key)
	if err != nil {
		return nil, mapMailboxErr(err)
	}
	return mailboxclient.DecodePull(raw)
}

func (m mailboxRemote) Delete(ctx context.Context, id mailboxclient.DropID) error {
	if m.client == nil {
		return ErrInvalid
	}
	return mapMailboxErr(m.client.MailboxDelete(ctx, id.String(), m.key))
}

func mapMailboxErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrInvalid):
		return mailboxclient.ErrInvalid
	case errors.Is(err, ErrUnauthorized):
		return mailboxclient.ErrUnauthorized
	case errors.Is(err, ErrForbidden):
		return mailboxclient.ErrForbidden
	case errors.Is(err, ErrNotFound):
		return mailboxclient.ErrNotFound
	case errors.Is(err, ErrConflict):
		return mailboxclient.ErrConflict
	case errors.Is(err, ErrRateLimited):
		return mailboxclient.ErrRateLimited
	default:
		return mailboxclient.ErrUnavailable
	}
}
