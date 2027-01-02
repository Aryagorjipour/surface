package connector

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/google/uuid"
)

func fedPeerBinds(got fedPeerResponse, pub string) bool {
	if got.Key != pub || got.Identity != pub {
		return false
	}
	if got.PreKeys != nil && got.PreKeys.IdentityKey != pub {
		return false
	}
	return true
}

type fedPeerResponse struct {
	Key      string            `json:"key"`
	Address  string            `json:"address"`
	State    string            `json:"state"`
	Identity string            `json:"identity"`
	PreKeys  *PreKeyBundleJSON `json:"prekeys,omitempty"`
}

type fedConnectBody struct {
	RequestID   string     `json:"request_id"`
	From        string     `json:"from"`
	To          string     `json:"to"`
	FromAddress string     `json:"from_address"`
	ICE         *ICESignal `json:"ice,omitempty"`
}

type fedICEBody struct {
	From       string   `json:"from"`
	Ufrag      string   `json:"ufrag"`
	Pwd        string   `json:"pwd"`
	Candidates []string `json:"candidates"`
}

func (h *Handlers) registerFed(mux *http.ServeMux) {
	h.routeFed(mux, "GET /fed/v1/peers/{pubkey}", "fed-lookup", h.handleFedPeer)
	h.routeFed(mux, "POST /fed/v1/connect", "fed-connect", h.handleFedConnect)
	h.routeFed(mux, "GET /fed/v1/requests/{id}", "fed-status", h.handleFedStatus)
	h.routeFed(mux, "POST /fed/v1/requests/{id}/ice", "fed-ice", h.handleFedICE)
	h.routeFed(mux, "GET /fed/v1/requests/{id}/ice", "fed-ice", h.handleFedICE)
	h.routeUser(mux, "GET /remote/lookup", "remote-lookup", h.handleRemoteLookup)
	h.routeUser(mux, "GET /remote/prekeys", "remote-prekeys", h.handleRemotePreKeys)
}

func (h *Handlers) routeFed(mux *http.ServeMux, pattern, op string, fn http.HandlerFunc) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		h.withSpan(pattern, w, r, func(w http.ResponseWriter, r *http.Request) {
			if !h.allowFedSource(r) {
				h.reject(w, http.StatusTooManyRequests, op, "too many requests")
				return
			}
			body, ok := h.readFedBody(w, r, op)
			if !ok {
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), fedBodyKey{}, body))
			if h.fed() == nil {
				h.reject(w, http.StatusForbidden, op, fedDisabledPhrase)
				return
			}
			version := strings.TrimSpace(r.Header.Get(fedHeaderVersion))
			if version != fedVersion {
				h.reject(w, http.StatusBadRequest, op, fedVersionPhrase)
				return
			}
			origin, pub, ok := h.verifyFedRequest(w, r, op, body)
			if !ok {
				return
			}
			ident := fedIdentityHint(r, body)
			if !h.fed().limits.Allow(origin, ident) {
				h.reject(w, http.StatusTooManyRequests, op, "too many requests")
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), fedOriginKey{}, origin))
			r = r.WithContext(context.WithValue(r.Context(), fedPubKey{}, pub))
			fn(w, r)
		})
	})
}

type fedBodyKey struct{}
type fedOriginKey struct{}
type fedPubKey struct{}

func fedBody(r *http.Request) []byte {
	if r == nil {
		return nil
	}
	body, _ := r.Context().Value(fedBodyKey{}).([]byte)
	return body
}

func fedOrigin(r *http.Request) string {
	if r == nil {
		return ""
	}
	origin, _ := r.Context().Value(fedOriginKey{}).(string)
	return origin
}

func (h *Handlers) allowFedSource(r *http.Request) bool {
	host := SourceHost("")
	if r != nil {
		host = SourceHost(r.RemoteAddr)
	}
	if fed := h.fed(); fed != nil && fed.limits != nil {
		return fed.limits.AllowSource(host)
	}
	if h == nil {
		return true
	}
	h.fedSourceOnce.Do(func() {
		if h.fedSources == nil {
			h.fedSources = NewFedLimits(fedDefaultAllow, fedDefaultAllow)
		}
	})
	return h.fedSources.AllowSource(host)
}

func (h *Handlers) readFedBody(w http.ResponseWriter, r *http.Request, op string) ([]byte, bool) {
	limit := fedBodyLimitDefault
	if h.lim().cfg.MaxBodyBytes > limit {
		limit = h.lim().cfg.MaxBodyBytes
	}
	return h.readBodyLimit(w, r, op, limit)
}

func (h *Handlers) verifyFedRequest(w http.ResponseWriter, r *http.Request, op string, body []byte) (string, string, bool) {
	fed := h.fed()
	originRaw := strings.TrimSpace(r.Header.Get(fedHeaderOrigin))
	keyText := strings.TrimSpace(r.Header.Get(fedHeaderKey))
	timestamp := strings.TrimSpace(r.Header.Get(fedHeaderTimestamp))
	sig := strings.TrimSpace(r.Header.Get(fedHeaderSig))
	if originRaw == "" || keyText == "" || timestamp == "" || sig == "" {
		h.reject(w, http.StatusUnauthorized, op, "unauthorized")
		return "", "", false
	}
	origin, err := connectorclient.NormalizeOrigin(originRaw)
	if err != nil {
		h.reject(w, http.StatusUnauthorized, op, "unauthorized")
		return "", "", false
	}
	if !parseFedTimestamp(timestamp, h.clock()) {
		h.reject(w, http.StatusUnauthorized, op, "unauthorized")
		return "", "", false
	}
	rawPub, err := base64.RawURLEncoding.DecodeString(keyText)
	if err != nil || len(rawPub) != ed25519.PublicKeySize {
		h.reject(w, http.StatusUnauthorized, op, "unauthorized")
		return "", "", false
	}
	if !fedVerify(ed25519.PublicKey(rawPub), fedVersion, r.Method, fedRequestPath(r), timestamp, sig, body) {
		h.reject(w, http.StatusUnauthorized, op, "unauthorized")
		return "", "", false
	}
	if !fed.allowed(origin, keyText) {
		h.reject(w, http.StatusForbidden, op, "forbidden")
		return "", "", false
	}
	return origin, keyText, true
}

func fedIdentityHint(r *http.Request, body []byte) string {
	if r == nil {
		return ""
	}
	if key := r.PathValue("pubkey"); session.ValidPublic(key) {
		return key
	}
	if len(body) == 0 {
		return ""
	}
	var hint struct {
		To   string `json:"to"`
		From string `json:"from"`
	}
	if err := json.Unmarshal(body, &hint); err != nil {
		return ""
	}
	if session.ValidPublic(hint.To) {
		return hint.To
	}
	if remote, ok := parseRemotePeer(hint.From); ok {
		return remote.PubKey
	}
	if session.ValidPublic(hint.From) {
		return hint.From
	}
	return ""
}

func (h *Handlers) handleFedPeer(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("pubkey")
	if fault, ok := ValidateKey(h.lim().cfg, key); !ok {
		h.reject(w, fault.Status, "fed-lookup", fault.Phrase)
		return
	}
	if !session.ValidPublic(key) {
		h.reject(w, http.StatusBadRequest, "fed-lookup", "invalid key")
		return
	}
	peer, err := h.localPeer(r.Context(), key)
	if err != nil {
		if err.Error() == "peer not found" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	out := fedPeerResponse{Key: peer.Key, Address: peer.Address, State: peer.State, Identity: peer.Identity}
	if bundle, err := h.fetchPreKeys(r.Context(), key); err == nil {
		js := bundleJSON(bundle)
		out.PreKeys = &js
	}
	h.writeJSON(w, 0, out)
}

func (h *Handlers) localPeer(ctx context.Context, key string) (peerResponse, error) {
	if h.presence == nil {
		return peerResponse{}, errors.New("store error")
	}
	addr, state, identity, _, err := h.presence.GetPeer(ctx, key)
	if err != nil {
		return peerResponse{}, err
	}
	return peerResponse{Key: key, Address: addr, State: state, Identity: identity}, nil
}

func (h *Handlers) handleFedConnect(w http.ResponseWriter, r *http.Request) {
	var req fedConnectBody
	if err := json.Unmarshal(fedBody(r), &req); err != nil {
		h.reject(w, http.StatusBadRequest, "fed-connect", "invalid json")
		return
	}
	from, ok := parseRemotePeer(req.From)
	if !ok || !session.ValidPublic(req.To) || req.FromAddress == "" {
		h.reject(w, http.StatusBadRequest, "fed-connect", "invalid connect")
		return
	}
	if from.Origin != fedOrigin(r) {
		h.reject(w, http.StatusForbidden, "fed-connect", "forbidden")
		return
	}
	if fault, ok := ValidateConnect(h.lim().cfg, from.PubKey, req.To, req.FromAddress); !ok {
		h.reject(w, fault.Status, "fed-connect", fault.Phrase)
		return
	}
	if req.ICE != nil {
		if err := validateICESignal(*req.ICE); err != nil {
			h.reject(w, http.StatusBadRequest, "fed-connect", "invalid ice signal")
			return
		}
	}
	if h.presence == nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	_, state, toIdentity, _, err := h.presence.GetPeer(r.Context(), req.To)
	if err != nil {
		if err.Error() == "peer not found" {
			http.Error(w, "target not found", http.StatusNotFound)
			return
		}
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if state != "available" {
		http.Error(w, "target not connectable", http.StatusConflict)
		return
	}
	if toIdentity == "" {
		http.Error(w, "identity required", http.StatusConflict)
		return
	}
	id := strings.TrimSpace(req.RequestID)
	if id == "" {
		id = uuid.NewString()
	}
	if fault, ok := ValidateID(h.lim().cfg, id); !ok {
		h.reject(w, fault.Status, "fed-connect", fault.Phrase)
		return
	}

	h.mu.Lock()
	if existing := h.byID[id]; existing != nil && RequestReadable(h.clock(), existing.expiresAt) {
		h.mu.Unlock()
		h.writeJSON(w, http.StatusOK, createdBody{RequestID: id, Status: existing.Status})
		return
	}
	if pending := h.pendingIDLocked(from.PubKey, req.To); pending != "" {
		h.mu.Unlock()
		h.writeJSON(w, http.StatusOK, createdBody{RequestID: pending, Status: "pending"})
		return
	}
	created := h.clock()
	lifetime := h.requestLifetime()
	cr := &ConnectRequest{
		ID:           id,
		FromKey:      from.PubKey,
		FromAddress:  req.FromAddress,
		FromIdentity: from.PubKey,
		ToKey:        req.To,
		ToIdentity:   toIdentity,
		Status:       "pending",
		Created:      created,
		expiresAt:    RequestDeadline(created, time.Time{}, false, lifetime),
		FromOrigin:   from.Origin,
	}
	if err := h.putRequest(r.Context(), cr, lifetime); err != nil {
		h.mu.Unlock()
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	h.insertLocked(cr)
	h.mu.Unlock()
	if req.ICE != nil {
		h.storeICE(id, from.PubKey, *req.ICE)
	}
	h.writeJSON(w, http.StatusCreated, createdBody{RequestID: cr.ID, Status: cr.Status})
}

func (h *Handlers) handleFedStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if fault, ok := ValidateID(h.lim().cfg, id); !ok {
		h.reject(w, fault.Status, "fed-status", fault.Phrase)
		return
	}
	h.mu.Lock()
	cr, ok := h.byID[id]
	if !ok || !RequestReadable(h.clock(), cr.expiresAt) {
		h.mu.Unlock()
		http.Error(w, "request not found", http.StatusNotFound)
		return
	}
	view := requestViewOf(cr)
	h.mu.Unlock()
	h.writeJSON(w, 0, view)
}

func (h *Handlers) handleFedICE(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if fault, ok := ValidateID(h.lim().cfg, id); !ok {
		h.reject(w, fault.Status, "fed-ice", fault.Phrase)
		return
	}
	h.mu.Lock()
	cr, found := h.byID[id]
	readable := found && cr != nil && RequestReadable(h.clock(), cr.expiresAt)
	status, fromKey, toKey := "", "", ""
	if readable {
		status, fromKey, toKey = cr.Status, cr.FromKey, cr.ToKey
	}
	h.mu.Unlock()
	if !readable {
		http.Error(w, "request not found", http.StatusNotFound)
		return
	}
	if status != "accepted" {
		h.reject(w, http.StatusConflict, "fed-ice", "request not accepted")
		return
	}
	switch r.Method {
	case http.MethodPost:
		var in fedICEBody
		if err := json.Unmarshal(fedBody(r), &in); err != nil {
			h.reject(w, http.StatusBadRequest, "fed-ice", "invalid ice signal")
			return
		}
		if in.From != fromKey && in.From != toKey {
			h.reject(w, http.StatusForbidden, "fed-ice", "forbidden")
			return
		}
		sig := ICESignal{Ufrag: in.Ufrag, Pwd: in.Pwd, Candidates: in.Candidates}
		if err := validateICESignal(sig); err != nil {
			h.reject(w, http.StatusBadRequest, "fed-ice", "invalid ice signal")
			return
		}
		h.storeICE(id, in.From, sig)
		h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case http.MethodGet:
		from := r.URL.Query().Get("from")
		if from != fromKey && from != toKey {
			h.reject(w, http.StatusForbidden, "fed-ice", "forbidden")
			return
		}
		peer := fromKey
		if from == fromKey {
			peer = toKey
		}
		h.writeJSON(w, http.StatusOK, h.loadICE(id, peer))
	default:
		h.reject(w, http.StatusMethodNotAllowed, "fed-ice", "method not allowed")
	}
}

func (h *Handlers) storeICE(id, identity string, in ICESignal) {
	h.iceMu.Lock()
	defer h.iceMu.Unlock()
	h.sweepICELocked()
	book := h.ices()
	note := book.byReq[id]
	if note == nil {
		note = &iceNote{sides: map[string]*iceSide{}, expires: h.clock().Add(h.iceTTL())}
		book.byReq[id] = note
	}
	side := note.sides[identity]
	if side == nil {
		side = &iceSide{seen: map[string]struct{}{}}
		note.sides[identity] = side
	}
	if in.Ufrag != "" {
		side.ufrag = in.Ufrag
	}
	if in.Pwd != "" {
		side.pwd = in.Pwd
	}
	for _, cand := range in.Candidates {
		if _, ok := side.seen[cand]; ok {
			continue
		}
		if len(side.candidates) >= iceMaxCandidates {
			break
		}
		side.seen[cand] = struct{}{}
		side.candidates = append(side.candidates, cand)
	}
	note.expires = h.clock().Add(h.iceTTL())
}

func (h *Handlers) loadICE(id, identity string) ICESignal {
	h.iceMu.Lock()
	defer h.iceMu.Unlock()
	h.sweepICELocked()
	var side *iceSide
	if note := h.ices().byReq[id]; note != nil {
		side = note.sides[identity]
	}
	return iceSignalOf(side)
}

func (h *Handlers) handleRemoteLookup(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSession(w, r, "remote-lookup"); !ok {
		return
	}
	peer, err := connectorclient.ParseRemoteAddr(r.URL.Query().Get("peer"))
	if err != nil {
		h.reject(w, http.StatusBadRequest, "remote-lookup", "invalid peer")
		return
	}
	if h.fed() == nil {
		h.reject(w, http.StatusForbidden, "remote-lookup", fedDisabledPhrase)
		return
	}
	got, status, phrase, err := h.fedLookup(r.Context(), peer)
	if err != nil {
		h.writeFedError(w, "remote-lookup", status, phrase, err)
		return
	}
	h.writeJSON(w, 0, peerResponse{Key: got.Key, Address: got.Address, State: got.State, Identity: got.Identity})
}

func (h *Handlers) handleRemotePreKeys(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSession(w, r, "remote-prekeys"); !ok {
		return
	}
	peer, err := connectorclient.ParseRemoteAddr(r.URL.Query().Get("peer"))
	if err != nil {
		h.reject(w, http.StatusBadRequest, "remote-prekeys", "invalid peer")
		return
	}
	if h.fed() == nil {
		h.reject(w, http.StatusForbidden, "remote-prekeys", fedDisabledPhrase)
		return
	}
	got, status, phrase, err := h.fedLookup(r.Context(), peer)
	if err != nil {
		h.writeFedError(w, "remote-prekeys", status, phrase, err)
		return
	}
	if got.PreKeys == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	h.writeJSON(w, 0, got.PreKeys)
}

func (h *Handlers) writeFedError(w http.ResponseWriter, op string, status int, phrase string, err error) {
	if status == 0 {
		status = http.StatusBadGateway
	}
	if phrase == "" {
		phrase = "federation failed"
	}
	if err != nil && h.logger != nil {
		h.logger.Info("federation", "op", op, "class", phrase)
	}
	h.reject(w, status, op, phrase)
}

func (h *Handlers) fedLookup(ctx context.Context, peer connectorclient.RemotePeer) (fedPeerResponse, int, string, error) {
	path := "/fed/v1/peers/" + url.PathEscape(peer.PubKey)
	raw, status, phrase, err := h.fedDo(ctx, http.MethodGet, peer.Origin, path, nil)
	if err != nil {
		return fedPeerResponse{}, status, phrase, err
	}
	var got fedPeerResponse
	if err := json.Unmarshal(raw, &got); err != nil {
		return fedPeerResponse{}, http.StatusBadGateway, "federation failed", err
	}
	if !fedPeerBinds(got, peer.PubKey) {
		return fedPeerResponse{}, http.StatusBadGateway, "federation failed", errors.New("federation failed")
	}
	return got, status, "", nil
}

func (h *Handlers) fedDo(ctx context.Context, method, origin, path string, body []byte) ([]byte, int, string, error) {
	fed := h.fed()
	if fed == nil {
		return nil, http.StatusForbidden, fedDisabledPhrase, errors.New(fedDisabledPhrase)
	}
	normalized, err := connectorclient.NormalizeOrigin(origin)
	if err != nil || !fed.allowedOrigin(normalized) {
		return nil, http.StatusForbidden, "forbidden", errors.New("forbidden")
	}
	origin = normalized
	if ctx == nil {
		ctx = context.Background()
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, origin+path, reader)
	if err != nil {
		return nil, http.StatusBadGateway, "federation failed", err
	}
	timestamp := strconv.FormatInt(h.clock().Unix(), 10)
	sig := fedSign(fed.key, fedVersion, method, path, timestamp, body)
	req.Header.Set(fedHeaderVersion, fedVersion)
	req.Header.Set(fedHeaderOrigin, fed.origin)
	req.Header.Set(fedHeaderKey, fed.pub)
	req.Header.Set(fedHeaderTimestamp, timestamp)
	req.Header.Set(fedHeaderSig, sig)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := fed.http.Do(req)
	if err != nil {
		return nil, http.StatusBadGateway, "federation failed", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, fedBodyLimitDefault))
	if err != nil {
		return nil, http.StatusBadGateway, "federation failed", err
	}
	phrase := strings.TrimSpace(string(raw))
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
		return raw, resp.StatusCode, "", nil
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, http.StatusBadGateway, "federation failed", errors.New("federation failed")
	}
	if phrase == "" {
		phrase = "federation failed"
	}
	return raw, resp.StatusCode, phrase, errors.New(phrase)
}

func (h *Handlers) handleFederatedConnect(w http.ResponseWriter, r *http.Request, req connectBody, remote connectorclient.RemotePeer) {
	if h.fed() == nil {
		h.reject(w, http.StatusForbidden, "connect", fedDisabledPhrase)
		return
	}
	if _, ok := h.requireIdentity(w, r, "connect", req.FromKey); !ok {
		return
	}
	if !h.lim().AllowKey(req.FromKey, remote.PubKey) {
		h.reject(w, http.StatusTooManyRequests, "connect", "too many requests")
		return
	}
	if h.presence == nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	_, _, fromIdentity, _, err := h.presence.GetPeer(r.Context(), req.FromKey)
	if err != nil {
		if err.Error() == "peer not found" {
			http.Error(w, "caller not found", http.StatusNotFound)
			return
		}
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if fromIdentity == "" {
		http.Error(w, "identity required", http.StatusConflict)
		return
	}

	h.mu.Lock()
	if id := h.pendingIDLocked(req.FromKey, remote.PubKey); id != "" {
		h.mu.Unlock()
		h.writeJSON(w, http.StatusOK, createdBody{RequestID: id, Status: "pending"})
		return
	}
	h.mu.Unlock()

	id := uuid.NewString()
	fromAddr := connectorclient.RemotePeer{PubKey: req.FromKey, Origin: h.fed().origin}.Address()
	payload, err := json.Marshal(fedConnectBody{
		RequestID:   id,
		From:        fromAddr,
		To:          remote.PubKey,
		FromAddress: req.FromAddress,
	})
	if err != nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	raw, status, phrase, err := h.fedDo(r.Context(), http.MethodPost, remote.Origin, "/fed/v1/connect", payload)
	if err != nil {
		h.writeFedError(w, "connect", status, phrase, err)
		return
	}
	var created createdBody
	if err := json.Unmarshal(raw, &created); err != nil || created.RequestID == "" {
		h.writeFedError(w, "connect", http.StatusBadGateway, "federation failed", err)
		return
	}
	now := h.clock()
	lifetime := h.requestLifetime()
	cr := &ConnectRequest{
		ID:           created.RequestID,
		FromKey:      req.FromKey,
		FromAddress:  req.FromAddress,
		FromIdentity: fromIdentity,
		ToKey:        remote.PubKey,
		ToIdentity:   remote.PubKey,
		Status:       "pending",
		Created:      now,
		expiresAt:    RequestDeadline(now, time.Time{}, false, lifetime),
		RemoteOrigin: remote.Origin,
		RemoteID:     created.RequestID,
	}
	h.mu.Lock()
	if existing := h.pendingIDLocked(req.FromKey, remote.PubKey); existing != "" {
		h.mu.Unlock()
		h.writeJSON(w, http.StatusOK, createdBody{RequestID: existing, Status: "pending"})
		return
	}
	if err := h.putRequest(r.Context(), cr, lifetime); err != nil {
		h.mu.Unlock()
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	h.insertLocked(cr)
	h.mu.Unlock()
	h.writeJSON(w, http.StatusCreated, createdBody{RequestID: cr.ID, Status: cr.Status})
}

func (h *Handlers) refreshFederated(ctx context.Context, cr *ConnectRequest) {
	if h == nil || cr == nil || cr.RemoteOrigin == "" || cr.RemoteID == "" || h.fed() == nil {
		return
	}
	if cr.Status != "pending" {
		return
	}
	path := "/fed/v1/requests/" + url.PathEscape(cr.RemoteID)
	raw, _, _, err := h.fedDo(ctx, http.MethodGet, cr.RemoteOrigin, path, nil)
	if err != nil {
		return
	}
	var view requestView
	if err := json.Unmarshal(raw, &view); err != nil {
		return
	}
	if view.Status != "accepted" && view.Status != "rejected" {
		return
	}
	h.mu.Lock()
	current := h.byID[cr.ID]
	if current == nil || current.Status != "pending" {
		h.mu.Unlock()
		return
	}
	now := h.clock()
	life := h.requestLifetime()
	updated := *current
	updated.Status = view.Status
	if view.ToIdentity != "" {
		updated.ToIdentity = view.ToIdentity
	}
	updated.expiresAt = RequestDeadline(current.Created, now, true, life)
	if err := h.putRequest(ctx, &updated, life); err != nil {
		h.mu.Unlock()
		return
	}
	current.Status = updated.Status
	current.ToIdentity = updated.ToIdentity
	current.expiresAt = updated.expiresAt
	h.mu.Unlock()
}

func (h *Handlers) relayFederatedICE(ctx context.Context, cr *ConnectRequest, identity string, signal ICESignal) {
	if h == nil || cr == nil || h.fed() == nil {
		return
	}
	origin := cr.RemoteOrigin
	id := cr.RemoteID
	if origin == "" {
		origin = cr.FromOrigin
		id = cr.ID
	}
	if origin == "" || id == "" {
		return
	}
	body, err := json.Marshal(fedICEBody{
		From:       identity,
		Ufrag:      signal.Ufrag,
		Pwd:        signal.Pwd,
		Candidates: signal.Candidates,
	})
	if err != nil {
		return
	}
	path := "/fed/v1/requests/" + url.PathEscape(id) + "/ice"
	_, _, _, _ = h.fedDo(ctx, http.MethodPost, origin, path, body)
}

func (h *Handlers) fetchFederatedICE(ctx context.Context, cr *ConnectRequest, identity string) (ICESignal, bool) {
	if h == nil || cr == nil || h.fed() == nil {
		return ICESignal{}, false
	}
	origin := cr.RemoteOrigin
	id := cr.RemoteID
	if origin == "" {
		origin = cr.FromOrigin
		id = cr.ID
	}
	if origin == "" || id == "" {
		return ICESignal{}, false
	}
	path := "/fed/v1/requests/" + url.PathEscape(id) + "/ice?from=" + url.QueryEscape(identity)
	raw, _, _, err := h.fedDo(ctx, http.MethodGet, origin, path, nil)
	if err != nil {
		return ICESignal{}, false
	}
	var got ICESignal
	if err := json.Unmarshal(raw, &got); err != nil {
		return ICESignal{}, false
	}
	if got.Candidates == nil {
		got.Candidates = []string{}
	}
	return got, true
}

func federatedRequest(cr *ConnectRequest) bool {
	return cr != nil && (cr.RemoteOrigin != "" || cr.FromOrigin != "")
}
