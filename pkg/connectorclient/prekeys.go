package connectorclient

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/Aryagorjipour/surface/pkg/session"
)

type oneTimePreKeyJSON struct {
	ID        uint32 `json:"id"`
	PublicKey string `json:"public_key"`
}

type preKeyUploadJSON struct {
	IdentityKey     string              `json:"identity_key"`
	IdentitySignKey string              `json:"identity_sign_key"`
	SignedPreKeyID  uint32              `json:"signed_prekey_id"`
	SignedPreKey    string              `json:"signed_prekey"`
	SignedPreKeySig string              `json:"signed_prekey_sig"`
	PQPreKeyID      uint32              `json:"pq_prekey_id,omitempty"`
	PQPreKey        string              `json:"pq_prekey,omitempty"`
	PQPreKeySig     string              `json:"pq_prekey_sig,omitempty"`
	OneTimePreKeys  []oneTimePreKeyJSON `json:"one_time_prekeys"`
}

type preKeyBundleJSON struct {
	IdentityKey     string             `json:"identity_key"`
	IdentitySignKey string             `json:"identity_sign_key"`
	SignedPreKeyID  uint32             `json:"signed_prekey_id"`
	SignedPreKey    string             `json:"signed_prekey"`
	SignedPreKeySig string             `json:"signed_prekey_sig"`
	PQPreKeyID      uint32             `json:"pq_prekey_id,omitempty"`
	PQPreKey        string             `json:"pq_prekey,omitempty"`
	PQPreKeySig     string             `json:"pq_prekey_sig,omitempty"`
	OneTimePreKey   *oneTimePreKeyJSON `json:"one_time_prekey,omitempty"`
}

type preKeyUploadReply struct {
	OK                      bool `json:"ok"`
	RemainingOneTimePreKeys int  `json:"remaining_one_time_prekeys"`
}

// PublishPreKeyBundle uploads this identity's signed prekey and unused one-time prekeys.
// bundle.IdentityKey must be this client's identity public key.
// The returned count is the connector's remaining unused one-time prekeys after the upload.
func (c *Client) PublishPreKeyBundle(ctx context.Context, bundle session.PreKeyBundle, oneTime []session.OneTimePreKey) (int, error) {
	if c == nil {
		return 0, ErrInvalid
	}
	if err := session.VerifyBundle(bundle); err != nil {
		return 0, ErrInvalid
	}
	if sessionPublicText(bundle.IdentityKey) != c.PublicKey() {
		return 0, ErrForbidden
	}
	body := preKeyUploadJSON{
		IdentityKey:     sessionPublicText(bundle.IdentityKey),
		IdentitySignKey: base64.RawURLEncoding.EncodeToString(bundle.IdentitySignKey),
		SignedPreKeyID:  bundle.SignedPreKeyID,
		SignedPreKey:    sessionPublicText(bundle.SignedPreKey),
		SignedPreKeySig: base64.RawURLEncoding.EncodeToString(bundle.SignedPreKeySig),
		OneTimePreKeys:  make([]oneTimePreKeyJSON, 0, len(oneTime)),
	}
	if bundle.HasPQPreKey() {
		body.PQPreKeyID = bundle.PQPreKeyID
		body.PQPreKey = base64.RawURLEncoding.EncodeToString(bundle.PQPreKey)
		body.PQPreKeySig = base64.RawURLEncoding.EncodeToString(bundle.PQPreKeySig)
	}
	for _, opk := range oneTime {
		text := sessionPublicText(opk.PublicKey)
		if opk.ID == 0 || text == "" {
			return 0, ErrInvalid
		}
		body.OneTimePreKeys = append(body.OneTimePreKeys, oneTimePreKeyJSON{ID: opk.ID, PublicKey: text})
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	resp, err := c.do(ctx, http.MethodPut, "/prekeys", raw, true, "")
	if err != nil {
		return 0, err
	}
	var reply preKeyUploadReply
	if err := json.Unmarshal(resp, &reply); err != nil {
		return 0, err
	}
	return reply.RemainingOneTimePreKeys, nil
}

// FetchPreKeyBundle returns targetPubKey's published bundle and pops at most one unused one-time prekey.
// The returned IdentityKey must match targetPubKey.
func (c *Client) FetchPreKeyBundle(ctx context.Context, targetPubKey string) (session.PreKeyBundle, error) {
	if c == nil || targetPubKey == "" {
		return session.PreKeyBundle{}, ErrInvalid
	}
	path := "/prekeys/" + url.PathEscape(targetPubKey)
	want := targetPubKey
	if remote, err := ParseRemoteAddr(targetPubKey); err == nil {
		path = "/remote/prekeys?peer=" + url.QueryEscape(remote.Address())
		want = remote.PubKey
	} else if !session.ValidPublic(targetPubKey) {
		return session.PreKeyBundle{}, ErrInvalid
	}
	var got preKeyBundleJSON
	if err := c.doJSON(ctx, http.MethodGet, path, nil, true, &got); err != nil {
		return session.PreKeyBundle{}, err
	}
	bundle, err := decodeFetchedBundle(got)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	if sessionPublicText(bundle.IdentityKey) != want {
		if want != targetPubKey {
			return session.PreKeyBundle{}, ErrIdentityMismatch
		}
		return session.PreKeyBundle{}, ErrForbidden
	}
	if err := session.VerifyBundle(bundle); err != nil {
		return session.PreKeyBundle{}, ErrInvalid
	}
	return bundle, nil
}

func decodeFetchedBundle(got preKeyBundleJSON) (session.PreKeyBundle, error) {
	ik, err := decodePublic(got.IdentityKey)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	sign, err := decodeFixed(got.IdentitySignKey, 32)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	spk, err := decodePublic(got.SignedPreKey)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	sig, err := decodeFixed(got.SignedPreKeySig, 64)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	bundle := session.PreKeyBundle{
		IdentityKey:     ik,
		IdentitySignKey: sign,
		SignedPreKeyID:  got.SignedPreKeyID,
		SignedPreKey:    spk,
		SignedPreKeySig: sig,
	}
	if got.OneTimePreKey != nil {
		pub, err := decodePublic(got.OneTimePreKey.PublicKey)
		if err != nil || got.OneTimePreKey.ID == 0 {
			return session.PreKeyBundle{}, ErrInvalid
		}
		bundle.OneTimePreKeyID = got.OneTimePreKey.ID
		bundle.OneTimePreKey = pub
	}
	if err := decodeFetchedPQ(got, &bundle); err != nil {
		return session.PreKeyBundle{}, err
	}
	return bundle, nil
}

func decodeFetchedPQ(got preKeyBundleJSON, bundle *session.PreKeyBundle) error {
	if got.PQPreKeyID == 0 && got.PQPreKey == "" && got.PQPreKeySig == "" {
		return nil
	}
	if got.PQPreKeyID == 0 || got.PQPreKey == "" || got.PQPreKeySig == "" {
		return ErrInvalid
	}
	key, err := decodeFixed(got.PQPreKey, 1568)
	if err != nil {
		return err
	}
	sig, err := decodeFixed(got.PQPreKeySig, 64)
	if err != nil {
		return err
	}
	bundle.PQPreKeyID = got.PQPreKeyID
	bundle.PQPreKey = key
	bundle.PQPreKeySig = sig
	return nil
}

func decodePublic(text string) ([]byte, error) {
	pub, err := session.ParsePublic(text)
	if err != nil {
		return nil, ErrInvalid
	}
	return pub.Bytes(), nil
}

func decodeFixed(text string, n int) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(raw) != n || base64.RawURLEncoding.EncodeToString(raw) != text {
		return nil, ErrInvalid
	}
	return raw, nil
}

func sessionPublicText(raw []byte) string {
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return ""
	}
	return session.PublicText(pub)
}
