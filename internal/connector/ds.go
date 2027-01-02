package connector

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Aryagorjipour/surface/internal/relay"
	"github.com/Aryagorjipour/surface/pkg/mls"
	"github.com/Aryagorjipour/surface/pkg/session"
)

const (
	dsBodyLimit   = 64 << 10
	dsDisabled    = "shared channel delivery service is not enabled"
	dsNotEntitled = "shared channels require an active paid or enterprise entitlement"
)

// ChannelsConfig is the connector Delivery Service setting.
type ChannelsConfig struct {
	Enabled      bool
	Policy       relay.Policy
	Entitlements relay.EntitlementStore
}

type channelsService struct {
	policy       relay.Policy
	entitlements relay.EntitlementStore
}

// SetChannels installs the Delivery Service. A disabled config leaves the routes
// mounted and returns a clear error.
func (h *Handlers) SetChannels(cfg ChannelsConfig) {
	if h == nil {
		return
	}
	if !cfg.Enabled {
		h.channels = nil
		return
	}
	policy := cfg.Policy
	if policy == "" {
		policy = relay.PolicyPaidOnly
	}
	store := cfg.Entitlements
	if store == nil {
		store = relay.NewMemoryEntitlementStore()
	}
	h.channels = &channelsService{policy: policy, entitlements: store}
	if db := h.dsDB(); db != nil {
		if err := migrateDS(context.Background(), db); err != nil && h.logger != nil {
			h.logger.Error("delivery service migrate", "err", err)
		}
	}
}

// LoadChannels builds a ChannelsConfig from the environment.
// SURFACE_CHANNELS off or unset leaves the Delivery Service disabled.
func LoadChannels(lookup func(string) (string, bool)) (ChannelsConfig, error) {
	if lookup == nil {
		return ChannelsConfig{}, nil
	}
	raw, _ := lookup("SURFACE_CHANNELS")
	on, err := parseChannelsFlag(raw)
	if err != nil {
		return ChannelsConfig{}, err
	}
	if !on {
		return ChannelsConfig{}, nil
	}
	policyRaw, _ := lookup("SURFACE_CHANNELS_POLICY")
	policy, err := relay.ParsePolicy(policyRaw)
	if err != nil {
		return ChannelsConfig{}, err
	}
	store := relay.NewMemoryEntitlementStore()
	if path, ok := lookup("SURFACE_CHANNELS_ENTITLEMENTS_FILE"); ok && strings.TrimSpace(path) != "" {
		if err := relay.LoadEntitlementsFile(store, path); err != nil {
			return ChannelsConfig{}, err
		}
	}
	return ChannelsConfig{Enabled: true, Policy: policy, Entitlements: store}, nil
}

func parseChannelsFlag(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "0", "false", "f", "off":
		return false, nil
	case "1", "true", "t", "on":
		return true, nil
	default:
		return false, errString("SURFACE_CHANNELS is not a boolean")
	}
}

func (h *Handlers) registerDS(mux *http.ServeMux) {
	h.routeUser(mux, "PUT /ds/key-packages", "ds-key-package", h.handlePutKeyPackage)
	h.routeUser(mux, "GET /ds/key-packages/{identity}", "ds-key-package", h.handleGetKeyPackage)
	h.routeUser(mux, "POST /ds/channels", "ds-channel", h.handleCreateChannel)
	h.routeUser(mux, "GET /ds/channels/{id}", "ds-channel", h.handleGetChannel)
	h.routeUser(mux, "POST /ds/channels/{id}/handshake", "ds-handshake", h.handlePutHandshake)
	h.routeUser(mux, "GET /ds/channels/{id}/handshake", "ds-handshake", h.handleGetHandshake)
	h.routeUser(mux, "POST /ds/channels/{id}/messages", "ds-message", h.handlePutMessage)
	h.routeUser(mux, "GET /ds/channels/{id}/messages", "ds-message", h.handleGetMessages)
	h.routeUser(mux, "PUT /ds/channels/{id}/publishers", "ds-publishers", h.handlePutPublishers)
}

func (h *Handlers) dsDB() *sql.DB {
	if h == nil {
		return nil
	}
	s, _ := h.presence.(*Store)
	if s == nil {
		return nil
	}
	return s.db
}

func (h *Handlers) requireDS(w http.ResponseWriter, r *http.Request, op string) (string, *sql.DB, bool) {
	id, ok := h.requireSession(w, r, op)
	if !ok {
		return "", nil, false
	}
	if h.channels == nil {
		h.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": dsDisabled})
		return "", nil, false
	}
	if _, err := relay.Authorize(r.Context(), h.channels.entitlements, h.channels.policy, id, 0, h.clock()); err != nil {
		h.writeJSON(w, http.StatusForbidden, map[string]string{"error": dsNotEntitled})
		return "", nil, false
	}
	db := h.dsDB()
	if db == nil {
		h.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": dsDisabled})
		return "", nil, false
	}
	if err := migrateDS(r.Context(), db); err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return "", nil, false
	}
	return id, db, true
}

type dsBlobBody struct {
	Blob      string `json:"blob"`
	Recipient string `json:"recipient"`
}

type dsChannelBody struct {
	ID         string   `json:"id"`
	Mode       string   `json:"mode"`
	Publishers []string `json:"publishers"`
}

func decodeBlob(raw string) ([]byte, error) {
	if raw == "" {
		return nil, mls.ErrPlaintext
	}
	blob, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(blob) == 0 {
		return nil, mls.ErrPlaintext
	}
	return blob, nil
}

func encodeBlob(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func identityBytes(text string) ([]byte, error) {
	pub, err := session.ParsePublic(text)
	if err != nil {
		return nil, err
	}
	return pub.Bytes(), nil
}

func (h *Handlers) handlePutKeyPackage(w http.ResponseWriter, r *http.Request) {
	id, db, ok := h.requireDS(w, r, "ds-key-package")
	if !ok {
		return
	}
	body, ok := h.readBodyLimit(w, r, "ds-key-package", dsBodyLimit)
	if !ok {
		return
	}
	var req dsBlobBody
	if err := json.Unmarshal(body, &req); err != nil {
		h.reject(w, http.StatusBadRequest, "ds-key-package", "invalid json")
		return
	}
	blob, err := decodeBlob(req.Blob)
	if err != nil {
		h.reject(w, http.StatusBadRequest, "ds-key-package", "mls blob is not ciphertext")
		return
	}
	kp, err := mls.ParseKeyPackage(blob)
	if err != nil {
		h.reject(w, http.StatusBadRequest, "ds-key-package", "mls blob is not ciphertext")
		return
	}
	want, err := identityBytes(id)
	if err != nil || string(kp.LeafNode.Credential.Identity) != string(want) {
		h.reject(w, http.StatusForbidden, "ds-key-package", "forbidden")
		return
	}
	if err := putKeyPackage(r.Context(), db, id, blob); err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return
	}
	h.writeJSON(w, 0, map[string]bool{"ok": true})
}

func (h *Handlers) handleGetKeyPackage(w http.ResponseWriter, r *http.Request) {
	_, db, ok := h.requireDS(w, r, "ds-key-package")
	if !ok {
		return
	}
	identity := r.PathValue("identity")
	if !session.ValidPublic(identity) {
		h.reject(w, http.StatusBadRequest, "ds-key-package", "invalid key")
		return
	}
	blob, err := getKeyPackage(r.Context(), db, identity)
	if errors.Is(err, errDSNotFound) {
		h.reject(w, http.StatusNotFound, "ds-key-package", "not found")
		return
	}
	if err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return
	}
	h.writeJSON(w, 0, map[string]string{"blob": encodeBlob(blob)})
}

func (h *Handlers) handleCreateChannel(w http.ResponseWriter, r *http.Request) {
	id, db, ok := h.requireDS(w, r, "ds-channel")
	if !ok {
		return
	}
	body, ok := h.readBodyLimit(w, r, "ds-channel", dsBodyLimit)
	if !ok {
		return
	}
	var req dsChannelBody
	if err := json.Unmarshal(body, &req); err != nil {
		h.reject(w, http.StatusBadRequest, "ds-channel", "invalid json")
		return
	}
	if req.ID == "" || (req.Mode != string(mls.ModeGroup) && req.Mode != string(mls.ModeBroadcast)) {
		h.reject(w, http.StatusBadRequest, "ds-channel", "invalid channel")
		return
	}
	publishers := req.Publishers
	if req.Mode == string(mls.ModeGroup) {
		publishers = nil
	}
	if req.Mode == string(mls.ModeBroadcast) {
		if len(publishers) == 0 {
			publishers = []string{id}
		}
		found := false
		for _, p := range publishers {
			if !session.ValidPublic(p) {
				h.reject(w, http.StatusBadRequest, "ds-channel", "invalid key")
				return
			}
			if p == id {
				found = true
			}
		}
		if !found {
			publishers = append(publishers, id)
		}
	}
	ch := dsChannel{
		ID:         req.ID,
		Mode:       req.Mode,
		Epoch:      0,
		Owner:      id,
		Publishers: publishers,
		Members:    []dsMember{{Identity: id, Leaf: 0}},
	}
	if err := insertChannel(r.Context(), db, ch); err != nil {
		h.reject(w, http.StatusConflict, "ds-channel", "channel exists")
		return
	}
	h.writeJSON(w, 0, ch)
}

func (h *Handlers) handleGetChannel(w http.ResponseWriter, r *http.Request) {
	id, db, ok := h.requireDS(w, r, "ds-channel")
	if !ok {
		return
	}
	ch, err := loadChannel(r.Context(), db, r.PathValue("id"))
	if errors.Is(err, errDSNotFound) {
		h.reject(w, http.StatusNotFound, "ds-channel", "not found")
		return
	}
	if err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return
	}
	if !memberOf(ch, id) {
		h.reject(w, http.StatusForbidden, "ds-channel", "forbidden")
		return
	}
	h.writeJSON(w, 0, ch)
}

func (h *Handlers) handlePutHandshake(w http.ResponseWriter, r *http.Request) {
	id, db, ok := h.requireDS(w, r, "ds-handshake")
	if !ok {
		return
	}
	ch, err := loadChannel(r.Context(), db, r.PathValue("id"))
	if errors.Is(err, errDSNotFound) {
		h.reject(w, http.StatusNotFound, "ds-handshake", "not found")
		return
	}
	if err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return
	}
	if !memberOf(ch, id) {
		h.reject(w, http.StatusForbidden, "ds-handshake", "forbidden")
		return
	}
	body, ok := h.readBodyLimit(w, r, "ds-handshake", dsBodyLimit)
	if !ok {
		return
	}
	var req dsBlobBody
	if err := json.Unmarshal(body, &req); err != nil {
		h.reject(w, http.StatusBadRequest, "ds-handshake", "invalid json")
		return
	}
	blob, err := decodeBlob(req.Blob)
	if err != nil {
		h.reject(w, http.StatusBadRequest, "ds-handshake", "mls blob is not ciphertext")
		return
	}
	info, err := mls.Inspect(blob)
	if err != nil {
		h.reject(w, http.StatusBadRequest, "ds-handshake", "mls blob is not ciphertext")
		return
	}
	switch info.Kind {
	case mls.KindWelcome:
		if req.Recipient == "" || !session.ValidPublic(req.Recipient) {
			h.reject(w, http.StatusBadRequest, "ds-handshake", "recipient required")
			return
		}
		if err := insertHandshake(r.Context(), db, ch.ID, string(info.Kind), ch.Epoch, req.Recipient, id, blob); err != nil {
			http.Error(w, "delivery service error", http.StatusInternalServerError)
			return
		}
		if !memberOf(ch, req.Recipient) {
			ch.Members = append(ch.Members, dsMember{Identity: req.Recipient, Leaf: nextLeaf(ch)})
			if err := saveChannel(r.Context(), db, ch); err != nil {
				http.Error(w, "delivery service error", http.StatusInternalServerError)
				return
			}
		}
	case mls.KindProposal:
		if err := insertHandshake(r.Context(), db, ch.ID, string(info.Kind), info.Epoch, "", id, blob); err != nil {
			http.Error(w, "delivery service error", http.StatusInternalServerError)
			return
		}
	case mls.KindCommit:
		if info.Epoch < ch.Epoch {
			h.reject(w, http.StatusConflict, "ds-handshake", errDSStale.Error())
			return
		}
		if info.Epoch > ch.Epoch {
			h.reject(w, http.StatusConflict, "ds-handshake", errDSConflict.Error())
			return
		}
		parsed, err := mls.ParsePublicCommit(blob)
		if err != nil {
			h.reject(w, http.StatusBadRequest, "ds-handshake", "mls blob is not ciphertext")
			return
		}
		for _, add := range parsed.Adds {
			text := sessionPublicFromBytes(add)
			if !memberOf(ch, text) {
				ch.Members = append(ch.Members, dsMember{Identity: text, Leaf: nextLeaf(ch)})
			}
		}
		for _, leaf := range parsed.Removes {
			kept := ch.Members[:0]
			for _, m := range ch.Members {
				if m.Leaf != leaf {
					kept = append(kept, m)
				}
			}
			ch.Members = kept
		}
		if parsed.HasRoles {
			pubs := make([]string, 0, len(parsed.Publishers))
			for _, p := range parsed.Publishers {
				pubs = append(pubs, sessionPublicFromBytes(p))
			}
			ch.Publishers = pubs
		}
		ch.Epoch = info.Epoch + 1
		if err := advanceChannelCommit(r.Context(), db, ch, info.Epoch, id, blob); err != nil {
			if errors.Is(err, errDSStale) {
				h.reject(w, http.StatusConflict, "ds-handshake", errDSStale.Error())
				return
			}
			http.Error(w, "delivery service error", http.StatusInternalServerError)
			return
		}
	default:
		h.reject(w, http.StatusBadRequest, "ds-handshake", "mls blob is not ciphertext")
		return
	}
	h.writeJSON(w, 0, map[string]any{"ok": true, "epoch": ch.Epoch})
}

func (h *Handlers) handleGetHandshake(w http.ResponseWriter, r *http.Request) {
	id, db, ok := h.requireDS(w, r, "ds-handshake")
	if !ok {
		return
	}
	ch, err := loadChannel(r.Context(), db, r.PathValue("id"))
	if errors.Is(err, errDSNotFound) {
		h.reject(w, http.StatusNotFound, "ds-handshake", "not found")
		return
	}
	if err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return
	}
	if !memberOf(ch, id) {
		h.reject(w, http.StatusForbidden, "ds-handshake", "forbidden")
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	rows, err := listHandshake(r.Context(), db, ch.ID, id, after)
	if err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{
			"id":        row.ID,
			"kind":      row.Kind,
			"epoch":     row.Epoch,
			"recipient": row.Recipient,
			"sender":    row.Sender,
			"blob":      encodeBlob(row.Blob),
		})
	}
	h.writeJSON(w, 0, map[string]any{"messages": out, "epoch": ch.Epoch})
}

func (h *Handlers) handlePutMessage(w http.ResponseWriter, r *http.Request) {
	id, db, ok := h.requireDS(w, r, "ds-message")
	if !ok {
		return
	}
	ch, err := loadChannel(r.Context(), db, r.PathValue("id"))
	if errors.Is(err, errDSNotFound) {
		h.reject(w, http.StatusNotFound, "ds-message", "not found")
		return
	}
	if err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return
	}
	if !memberOf(ch, id) {
		h.reject(w, http.StatusForbidden, "ds-message", "forbidden")
		return
	}
	if ch.Mode == string(mls.ModeBroadcast) && !publisherOf(ch, id) {
		h.reject(w, http.StatusForbidden, "ds-message", "forbidden")
		return
	}
	body, ok := h.readBodyLimit(w, r, "ds-message", dsBodyLimit)
	if !ok {
		return
	}
	var req dsBlobBody
	if err := json.Unmarshal(body, &req); err != nil {
		h.reject(w, http.StatusBadRequest, "ds-message", "invalid json")
		return
	}
	blob, err := decodeBlob(req.Blob)
	if err != nil {
		h.reject(w, http.StatusBadRequest, "ds-message", "mls blob is not ciphertext")
		return
	}
	info, err := mls.Inspect(blob)
	if err != nil || info.Kind != mls.KindApplication {
		h.reject(w, http.StatusBadRequest, "ds-message", "mls blob is not ciphertext")
		return
	}
	if err := insertMessage(r.Context(), db, ch.ID, info.Epoch, id, blob); err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return
	}
	h.writeJSON(w, 0, map[string]bool{"ok": true})
}

func (h *Handlers) handleGetMessages(w http.ResponseWriter, r *http.Request) {
	id, db, ok := h.requireDS(w, r, "ds-message")
	if !ok {
		return
	}
	ch, err := loadChannel(r.Context(), db, r.PathValue("id"))
	if errors.Is(err, errDSNotFound) {
		h.reject(w, http.StatusNotFound, "ds-message", "not found")
		return
	}
	if err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return
	}
	if !memberOf(ch, id) {
		h.reject(w, http.StatusForbidden, "ds-message", "forbidden")
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	rows, err := listMessages(r.Context(), db, ch.ID, after)
	if err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{
			"id":     row.ID,
			"epoch":  row.Epoch,
			"sender": row.Sender,
			"blob":   encodeBlob(row.Blob),
		})
	}
	h.writeJSON(w, 0, map[string]any{"messages": out})
}

func (h *Handlers) handlePutPublishers(w http.ResponseWriter, r *http.Request) {
	id, db, ok := h.requireDS(w, r, "ds-publishers")
	if !ok {
		return
	}
	ch, err := loadChannel(r.Context(), db, r.PathValue("id"))
	if errors.Is(err, errDSNotFound) {
		h.reject(w, http.StatusNotFound, "ds-publishers", "not found")
		return
	}
	if err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return
	}
	if ch.Owner != id {
		h.reject(w, http.StatusForbidden, "ds-publishers", "forbidden")
		return
	}
	body, ok := h.readBodyLimit(w, r, "ds-publishers", dsBodyLimit)
	if !ok {
		return
	}
	var req dsChannelBody
	if err := json.Unmarshal(body, &req); err != nil {
		h.reject(w, http.StatusBadRequest, "ds-publishers", "invalid json")
		return
	}
	for _, p := range req.Publishers {
		if !session.ValidPublic(p) {
			h.reject(w, http.StatusBadRequest, "ds-publishers", "invalid key")
			return
		}
	}
	ch.Publishers = req.Publishers
	if err := saveChannel(r.Context(), db, ch); err != nil {
		http.Error(w, "delivery service error", http.StatusInternalServerError)
		return
	}
	h.writeJSON(w, 0, ch)
}

func sessionPublicFromBytes(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}
