package connector

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sync"

	"github.com/Aryagorjipour/surface/pkg/session"
)

const (
	maxOneTimeUpload     = 100
	maxOneTimeStored     = 200
	maxPreKeyUploadBytes = 16 << 10
	pqPreKeyBytes        = 1568
	pqPreKeySigBytes     = 64
)

func mailboxStageBodyLimit(configured int) int {
	need := 32 << 10
	if configured > need {
		return configured
	}
	return need
}

func prekeyUploadBodyLimit(configured int) int {
	if configured > maxPreKeyUploadBytes {
		return configured
	}
	return maxPreKeyUploadBytes
}

var errPreKeyNotFound = errors.New("prekey bundle not found")

// OneTimePreKeyJSON is one unused one-time prekey on the connector wire.
type OneTimePreKeyJSON struct {
	ID        uint32 `json:"id"`
	PublicKey string `json:"public_key"`
}

// PreKeyUpload is the authenticated publish body for PUT /prekeys.
type PreKeyUpload struct {
	IdentityKey     string              `json:"identity_key"`
	IdentitySignKey string              `json:"identity_sign_key"`
	SignedPreKeyID  uint32              `json:"signed_prekey_id"`
	SignedPreKey    string              `json:"signed_prekey"`
	SignedPreKeySig string              `json:"signed_prekey_sig"`
	PQPreKeyID      uint32              `json:"pq_prekey_id,omitempty"`
	PQPreKey        string              `json:"pq_prekey,omitempty"`
	PQPreKeySig     string              `json:"pq_prekey_sig,omitempty"`
	OneTimePreKeys  []OneTimePreKeyJSON `json:"one_time_prekeys"`
}

// PreKeyBundleJSON is the fetch body for GET /prekeys/{pubkey}.
type PreKeyBundleJSON struct {
	IdentityKey     string             `json:"identity_key"`
	IdentitySignKey string             `json:"identity_sign_key"`
	SignedPreKeyID  uint32             `json:"signed_prekey_id"`
	SignedPreKey    string             `json:"signed_prekey"`
	SignedPreKeySig string             `json:"signed_prekey_sig"`
	PQPreKeyID      uint32             `json:"pq_prekey_id,omitempty"`
	PQPreKey        string             `json:"pq_prekey,omitempty"`
	PQPreKeySig     string             `json:"pq_prekey_sig,omitempty"`
	OneTimePreKey   *OneTimePreKeyJSON `json:"one_time_prekey,omitempty"`
}

type storedPreKeys struct {
	identityKey     []byte
	identitySignKey []byte
	signedPreKeyID  uint32
	signedPreKey    []byte
	signedPreKeySig []byte
	pqPreKeyID      uint32
	pqPreKey        []byte
	pqPreKeySig     []byte
	unused          map[uint32][]byte
	consumed        map[uint32]struct{}
}

type memoryPreKeys struct {
	mu     sync.Mutex
	byPeer map[string]*storedPreKeys
}

func newMemoryPreKeys() *memoryPreKeys {
	return &memoryPreKeys{byPeer: make(map[string]*storedPreKeys)}
}

func (m *memoryPreKeys) publish(_ context.Context, peer string, next *storedPreKeys, incoming []session.OneTimePreKey) (int, error) {
	if m == nil || peer == "" || next == nil {
		return 0, errPreKeyNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.byPeer[peer]
	if cur == nil {
		cur = &storedPreKeys{
			unused:   make(map[uint32][]byte),
			consumed: make(map[uint32]struct{}),
		}
		m.byPeer[peer] = cur
	}
	cur.identityKey = append([]byte(nil), next.identityKey...)
	cur.identitySignKey = append([]byte(nil), next.identitySignKey...)
	cur.signedPreKeyID = next.signedPreKeyID
	cur.signedPreKey = append([]byte(nil), next.signedPreKey...)
	cur.signedPreKeySig = append([]byte(nil), next.signedPreKeySig...)
	cur.pqPreKeyID = next.pqPreKeyID
	cur.pqPreKey = append([]byte(nil), next.pqPreKey...)
	cur.pqPreKeySig = append([]byte(nil), next.pqPreKeySig...)
	if cur.unused == nil {
		cur.unused = make(map[uint32][]byte)
	}
	if cur.consumed == nil {
		cur.consumed = make(map[uint32]struct{})
	}
	for _, opk := range incoming {
		if _, used := cur.consumed[opk.ID]; used {
			continue
		}
		if _, held := cur.unused[opk.ID]; held {
			continue
		}
		if len(cur.unused) >= maxOneTimeStored {
			break
		}
		cur.unused[opk.ID] = append([]byte(nil), opk.PublicKey...)
	}
	return len(cur.unused), nil
}

func (m *memoryPreKeys) fetch(_ context.Context, peer string) (session.PreKeyBundle, error) {
	if m == nil || peer == "" {
		return session.PreKeyBundle{}, errPreKeyNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.byPeer[peer]
	if cur == nil {
		return session.PreKeyBundle{}, errPreKeyNotFound
	}
	bundle := session.PreKeyBundle{
		IdentityKey:     append([]byte(nil), cur.identityKey...),
		IdentitySignKey: append([]byte(nil), cur.identitySignKey...),
		SignedPreKeyID:  cur.signedPreKeyID,
		SignedPreKey:    append([]byte(nil), cur.signedPreKey...),
		SignedPreKeySig: append([]byte(nil), cur.signedPreKeySig...),
		PQPreKeyID:      cur.pqPreKeyID,
		PQPreKey:        append([]byte(nil), cur.pqPreKey...),
		PQPreKeySig:     append([]byte(nil), cur.pqPreKeySig...),
	}
	var picked uint32
	var found bool
	for id := range cur.unused {
		if !found || id < picked {
			picked = id
			found = true
		}
	}
	if found {
		bundle.OneTimePreKeyID = picked
		bundle.OneTimePreKey = append([]byte(nil), cur.unused[picked]...)
		delete(cur.unused, picked)
		cur.consumed[picked] = struct{}{}
	}
	return bundle, nil
}

func (h *Handlers) prekeyBook() *memoryPreKeys {
	if h == nil {
		return nil
	}
	h.prekeyOnce.Do(func() {
		if h.prekeys == nil {
			h.prekeys = newMemoryPreKeys()
		}
	})
	return h.prekeys
}

func (h *Handlers) handlePutPreKeys(w http.ResponseWriter, r *http.Request) {
	identity, ok := h.requireSession(w, r, "prekeys")
	if !ok {
		return
	}
	if !h.lim().AllowKey(identity) {
		h.reject(w, http.StatusTooManyRequests, "prekeys", "too many requests")
		return
	}
	body, ok := h.readBodyLimit(w, r, "prekeys", prekeyUploadBodyLimit(h.lim().cfg.MaxBodyBytes))
	if !ok {
		return
	}
	var req PreKeyUpload
	if err := json.Unmarshal(body, &req); err != nil {
		h.reject(w, http.StatusBadRequest, "prekeys", "invalid json")
		return
	}
	if req.IdentityKey != identity {
		h.reject(w, http.StatusForbidden, "prekeys", "forbidden")
		return
	}
	bundle, opks, err := parsePreKeyUpload(req)
	if err != nil {
		h.reject(w, http.StatusBadRequest, "prekeys", "invalid prekeys")
		return
	}
	if err := session.VerifyBundle(bundle); err != nil {
		h.reject(w, http.StatusBadRequest, "prekeys", "invalid prekeys")
		return
	}
	stored := &storedPreKeys{
		identityKey:     append([]byte(nil), bundle.IdentityKey...),
		identitySignKey: append([]byte(nil), bundle.IdentitySignKey...),
		signedPreKeyID:  bundle.SignedPreKeyID,
		signedPreKey:    append([]byte(nil), bundle.SignedPreKey...),
		signedPreKeySig: append([]byte(nil), bundle.SignedPreKeySig...),
		pqPreKeyID:      bundle.PQPreKeyID,
		pqPreKey:        append([]byte(nil), bundle.PQPreKey...),
		pqPreKeySig:     append([]byte(nil), bundle.PQPreKeySig...),
	}
	remaining, err := h.publishPreKeys(r.Context(), identity, stored, opks)
	if err != nil {
		if h.logger != nil {
			h.logger.Error("prekeys publish", "err", err)
		}
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	h.writeJSON(w, 0, map[string]any{"ok": true, "remaining_one_time_prekeys": remaining})
}

func (h *Handlers) handleGetPreKeys(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("pubkey")
	if key == "" {
		h.reject(w, http.StatusBadRequest, "prekeys", "missing key")
		return
	}
	if fault, ok := ValidateKey(h.lim().cfg, key); !ok {
		h.reject(w, fault.Status, "prekeys", fault.Phrase)
		return
	}
	if _, ok := h.requireSession(w, r, "prekeys"); !ok {
		return
	}
	if !h.lim().AllowKey(key) {
		h.reject(w, http.StatusTooManyRequests, "prekeys", "too many requests")
		return
	}
	bundle, err := h.fetchPreKeys(r.Context(), key)
	if err != nil {
		if errors.Is(err, errPreKeyNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if h.logger != nil {
			h.logger.Error("prekeys fetch", "err", err)
		}
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	h.writeJSON(w, 0, bundleJSON(bundle))
}

func (h *Handlers) publishPreKeys(ctx context.Context, peer string, stored *storedPreKeys, opks []session.OneTimePreKey) (int, error) {
	if h.prekeyRedis != nil {
		return h.prekeyRedis.publishPreKeys(ctx, peer, stored, opks)
	}
	return h.prekeyBook().publish(ctx, peer, stored, opks)
}

func (h *Handlers) fetchPreKeys(ctx context.Context, peer string) (session.PreKeyBundle, error) {
	if h.prekeyRedis != nil {
		return h.prekeyRedis.fetchPreKeys(ctx, peer)
	}
	return h.prekeyBook().fetch(ctx, peer)
}

func parsePreKeyUpload(req PreKeyUpload) (session.PreKeyBundle, []session.OneTimePreKey, error) {
	if len(req.OneTimePreKeys) > maxOneTimeUpload {
		return session.PreKeyBundle{}, nil, errPreKeyNotFound
	}
	ik, err := decodeKey32(req.IdentityKey)
	if err != nil {
		return session.PreKeyBundle{}, nil, err
	}
	sign, err := decodeRaw(req.IdentitySignKey, 32)
	if err != nil {
		return session.PreKeyBundle{}, nil, err
	}
	spk, err := decodeKey32(req.SignedPreKey)
	if err != nil {
		return session.PreKeyBundle{}, nil, err
	}
	sig, err := decodeRaw(req.SignedPreKeySig, 64)
	if err != nil {
		return session.PreKeyBundle{}, nil, err
	}
	bundle := session.PreKeyBundle{
		IdentityKey:     ik,
		IdentitySignKey: sign,
		SignedPreKeyID:  req.SignedPreKeyID,
		SignedPreKey:    spk,
		SignedPreKeySig: sig,
	}
	if err := parsePQUpload(req, &bundle); err != nil {
		return session.PreKeyBundle{}, nil, err
	}
	opks := make([]session.OneTimePreKey, 0, len(req.OneTimePreKeys))
	seen := make(map[uint32]struct{}, len(req.OneTimePreKeys))
	for _, item := range req.OneTimePreKeys {
		if item.ID == 0 {
			return session.PreKeyBundle{}, nil, errPreKeyNotFound
		}
		if _, dup := seen[item.ID]; dup {
			return session.PreKeyBundle{}, nil, errPreKeyNotFound
		}
		seen[item.ID] = struct{}{}
		pub, err := decodeKey32(item.PublicKey)
		if err != nil {
			return session.PreKeyBundle{}, nil, err
		}
		opks = append(opks, session.OneTimePreKey{ID: item.ID, PublicKey: pub})
	}
	return bundle, opks, nil
}

func bundleJSON(bundle session.PreKeyBundle) PreKeyBundleJSON {
	out := PreKeyBundleJSON{
		IdentityKey:     sessionPublicText(bundle.IdentityKey),
		IdentitySignKey: base64.RawURLEncoding.EncodeToString(bundle.IdentitySignKey),
		SignedPreKeyID:  bundle.SignedPreKeyID,
		SignedPreKey:    sessionPublicText(bundle.SignedPreKey),
		SignedPreKeySig: base64.RawURLEncoding.EncodeToString(bundle.SignedPreKeySig),
	}
	if bundle.HasOneTimePreKey() {
		out.OneTimePreKey = &OneTimePreKeyJSON{
			ID:        bundle.OneTimePreKeyID,
			PublicKey: sessionPublicText(bundle.OneTimePreKey),
		}
	}
	if bundle.HasPQPreKey() {
		out.PQPreKeyID = bundle.PQPreKeyID
		out.PQPreKey = encodeRaw(bundle.PQPreKey)
		out.PQPreKeySig = encodeRaw(bundle.PQPreKeySig)
	}
	return out
}

func parsePQUpload(req PreKeyUpload, bundle *session.PreKeyBundle) error {
	if req.PQPreKeyID == 0 && req.PQPreKey == "" && req.PQPreKeySig == "" {
		return nil
	}
	if req.PQPreKeyID == 0 || req.PQPreKey == "" || req.PQPreKeySig == "" {
		return errPreKeyNotFound
	}
	key, err := decodeRaw(req.PQPreKey, pqPreKeyBytes)
	if err != nil {
		return err
	}
	sig, err := decodeRaw(req.PQPreKeySig, pqPreKeySigBytes)
	if err != nil {
		return err
	}
	bundle.PQPreKeyID = req.PQPreKeyID
	bundle.PQPreKey = key
	bundle.PQPreKeySig = sig
	return nil
}

func decodeKey32(text string) ([]byte, error) {
	raw, err := decodeRaw(text, 32)
	if err != nil {
		return nil, err
	}
	if _, err := ecdh.X25519().NewPublicKey(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func decodeRaw(text string, n int) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(raw) != n {
		return nil, errPreKeyNotFound
	}
	if base64.RawURLEncoding.EncodeToString(raw) != text {
		return nil, errPreKeyNotFound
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
