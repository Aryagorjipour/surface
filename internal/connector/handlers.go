package connector

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

const tracerName = "github.com/Aryagorjipour/surface/connector"

type ConnectRequest struct {
	ID           string    `json:"request_id"`
	FromKey      string    `json:"from_key"`
	FromAddress  string    `json:"from_address"`
	FromIdentity string    `json:"from_identity"`
	ToKey        string    `json:"to_key"`
	ToIdentity   string    `json:"to_identity"`
	Status       string    `json:"status"`
	Created      time.Time `json:"created"`
	FromOrigin   string    `json:"from_origin,omitempty"`
	RemoteOrigin string    `json:"remote_origin,omitempty"`
	RemoteID     string    `json:"remote_id,omitempty"`
	expiresAt    time.Time `json:"-"`
}

type connectBody struct {
	FromKey     string `json:"from_key"`
	ToKey       string `json:"to_key"`
	FromAddress string `json:"from_address"`
}

type createdBody struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
}

type requestView struct {
	RequestID    string    `json:"request_id"`
	FromKey      string    `json:"from_key"`
	FromAddress  string    `json:"from_address"`
	FromIdentity string    `json:"from_identity"`
	ToKey        string    `json:"to_key"`
	ToIdentity   string    `json:"to_identity"`
	Status       string    `json:"status"`
	Created      time.Time `json:"created"`
	FromOrigin   string    `json:"from_origin,omitempty"`
}

type statusBody struct {
	Status string `json:"status"`
}

type Handlers struct {
	presence       Presence
	logger         *slog.Logger
	mu             sync.RWMutex
	byID           map[string]*ConnectRequest
	byToKey        map[string][]string
	requests       RequestLog
	tracerProvider trace.TracerProvider
	limits         *Limits
	limitsOnce     sync.Once
	now            func() time.Time
	lifetime       time.Duration
	silence        time.Duration
	bearer         string
	census         bool
	punchMu        sync.Mutex
	punch          *punchBook
	iceMu          sync.Mutex
	ice            *iceBook
	authOnce       sync.Once
	challenges     *challengeBook
	sessionSecret  []byte
	relay          *relayIssuer
	prekeyOnce     sync.Once
	prekeys        *memoryPreKeys
	prekeyRedis    *RedisCache
	channels       *channelsService
	federation     *fedService
	rotated        *rotatedBook
	fedSources     *FedLimits
	fedSourceOnce  sync.Once
}

// NewHandlers returns handlers backed by presence and an optional request log.
// A nil TracerProvider uses a no-op provider. A nil RequestLog disables Redis.
func NewHandlers(presence Presence, requests RequestLog, logger *slog.Logger, tp trace.TracerProvider) *Handlers {
	if tp == nil {
		tp = noop.NewTracerProvider()
	}
	h := &Handlers{
		presence:       livePresence(presence),
		requests:       liveRequests(requests),
		logger:         logger,
		tracerProvider: tp,
		byID:           make(map[string]*ConnectRequest),
		byToKey:        make(map[string][]string),
		prekeys:        newMemoryPreKeys(),
	}
	if cache, ok := requests.(*RedisCache); ok && cache != nil {
		h.prekeyRedis = cache
	}
	return h
}

func (h *Handlers) SetLimits(l *Limits) {
	h.limits = l
}

// SetNow replaces the clock used for request deadlines and peer staleness.
func (h *Handlers) SetNow(now func() time.Time) {
	if now == nil {
		now = time.Now
	}
	h.now = now
	if h.presence != nil {
		h.presence.SetNow(now)
	}
	h.ensureAuth()
	if h.challenges != nil {
		h.challenges.setNow(now)
	}
}

// SetLifetime installs the request lifetime. Zero keeps the 10-minute default.
func (h *Handlers) SetLifetime(d time.Duration) {
	h.lifetime = d
}

// SetBearer installs the optional network-join token.
// An empty token leaves the connector in open public mode.
func (h *Handlers) SetBearer(token string) {
	if h == nil {
		return
	}
	h.bearer = token
}

// SetCensus turns the operator count routes on. A later call still applies.
func (h *Handlers) SetCensus(on bool) {
	if h == nil {
		return
	}
	h.census = on
}

// SetSilenceWindow installs the liveness window on the handlers and the store.
// Open does not choose the window. Zero keeps the 90-second default.
func (h *Handlers) SetSilenceWindow(d time.Duration) {
	h.silence = d
	if h.presence != nil {
		h.presence.SetSilenceWindow(d)
	}
}

func (h *Handlers) clock() time.Time {
	if h.now == nil {
		return time.Now()
	}
	return h.now()
}

func (h *Handlers) requestLifetime() time.Duration {
	if h.lifetime > 0 {
		return h.lifetime
	}
	return DefaultExpiryConfig().RequestLifetime
}

func (h *Handlers) silenceWindow() time.Duration {
	if h.silence > 0 {
		return h.silence
	}
	return DefaultExpiryConfig().SilenceWindow
}

func (h *Handlers) lim() *Limits {
	h.limitsOnce.Do(func() {
		if h.limits == nil {
			h.limits = NewLimits(DefaultConfig())
		}
	})
	return h.limits
}

func (h *Handlers) Register(mux *http.ServeMux) {
	h.routeJoin(mux, "POST /auth/challenge", "challenge", h.handleChallenge)
	h.routeJoin(mux, "POST /auth/verify", "verify", h.handleVerify)
	h.routeUser(mux, "POST /peers", "register", h.handleUpsertPeer)
	h.routeUser(mux, "GET /peers/{key}", "lookup", h.handleGetPeer)
	h.routeUser(mux, "PUT /prekeys", "prekeys", h.handlePutPreKeys)
	h.routeUser(mux, "POST /prekeys", "prekeys", h.handlePutPreKeys)
	h.routeUser(mux, "GET /prekeys/{pubkey}", "prekeys", h.handleGetPreKeys)
	h.routeUser(mux, "POST /connect", "connect", h.handleConnect)
	h.routeUser(mux, "GET /pending", "pending", h.handlePending)
	h.routeUser(mux, "POST /requests/{id}/accept", "accept", h.handleAccept)
	h.routeUser(mux, "POST /requests/{id}/reject", "reject", h.handleReject)
	h.routeUser(mux, "GET /requests/{id}", "status", h.handleRequestStatus)
	h.routeUser(mux, "POST /requests/{id}/punch", "punch", h.handlePunch)
	h.routeUser(mux, "POST /requests/{id}/ice", "ice", h.handleICE)
	h.routeUser(mux, "GET /requests/{id}/ice", "ice", h.handleICE)
	h.routeUser(mux, "POST /relay/credentials", "relay-credentials", h.handleRelayCredentials)
	h.registerDS(mux)
	h.registerFed(mux)
	h.routeOperator(mux, "GET /operator/peers", "census-peers", h.handleCensusPeers)
	h.routeOperator(mux, "GET /operator/pending", "census-pending", h.handleCensusPending)
	mux.HandleFunc("GET /health", h.handleHealth)
	// An extra path still uses this handler, so the span stays GET /health.
	mux.HandleFunc("GET /health/", h.handleHealth)
}

func (h *Handlers) routeJoin(mux *http.ServeMux, pattern, op string, fn http.HandlerFunc) {
	h.route(mux, pattern, op, false, fn)
}

func (h *Handlers) routeUser(mux *http.ServeMux, pattern, op string, fn http.HandlerFunc) {
	h.route(mux, pattern, op, false, fn)
}

func (h *Handlers) routeOperator(mux *http.ServeMux, pattern, op string, fn http.HandlerFunc) {
	h.route(mux, pattern, op, true, fn)
}

func (h *Handlers) route(mux *http.ServeMux, pattern, op string, operator bool, fn http.HandlerFunc) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		h.withSpan(pattern, w, r, func(w http.ResponseWriter, r *http.Request) {
			if !h.lim().AllowSource(SourceHost(r.RemoteAddr)) {
				h.reject(w, http.StatusTooManyRequests, op, "too many requests")
				return
			}
			if operator {
				if h.bearer == "" || !bearerOK(h.bearer, r.Header.Get("Authorization")) {
					h.reject(w, http.StatusUnauthorized, op, "unauthorized")
					return
				}
			} else if !h.joinOK(r.Header.Get("Authorization")) {
				h.reject(w, http.StatusUnauthorized, op, "unauthorized")
				return
			}
			fn(w, r)
		})
	})
}

// withSpan records one span named with the route template. The only attributes
// are endpoint and the HTTP status written to the client.
func (h *Handlers) withSpan(pattern string, w http.ResponseWriter, r *http.Request, fn func(http.ResponseWriter, *http.Request)) {
	ctx, span := h.tracer().Start(r.Context(), pattern)
	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	defer func() {
		span.SetAttributes(
			attribute.String("endpoint", pattern),
			attribute.Int("status", sw.status),
		)
		span.End()
	}()
	fn(sw, r.WithContext(ctx))
}

func (h *Handlers) tracer() trace.Tracer {
	var tp trace.TracerProvider = noop.NewTracerProvider()
	if h != nil && h.tracerProvider != nil {
		tp = h.tracerProvider
	}
	return tp.Tracer(tracerName)
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (s *statusWriter) WriteHeader(code int) {
	if !s.wrote {
		s.status = code
		s.wrote = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if !s.wrote {
		s.status = http.StatusOK
		s.wrote = true
	}
	return s.ResponseWriter.Write(b)
}

// handleHealth is outside the bearer check and the source allowance.
// The body is the word ok and a newline. It does not register a peer.
func (h *Handlers) handleHealth(w http.ResponseWriter, r *http.Request) {
	h.withSpan("GET /health", w, r, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
}

// joinOK accepts an omitted join token when none is configured.
// When a join token is configured, Authorization: Bearer must match.
func (h *Handlers) joinOK(header string) bool {
	if h == nil || h.bearer == "" {
		return true
	}
	return bearerOK(h.bearer, header)
}

// bearerOK accepts only Authorization: Bearer after the source allowance.
// An empty expected token rejects the check. A missing header is rejected
// without comparing the token. A present token is compared as SHA-256 digests.
func bearerOK(expected, header string) bool {
	if expected == "" {
		return false
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	presented := header[len(prefix):]
	sumE := sha256.Sum256([]byte(expected))
	sumP := sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(sumE[:], sumP[:]) == 1
}

func (h *Handlers) reject(w http.ResponseWriter, status int, op, class string) {
	if h.logger != nil {
		h.logger.Info("refused", "op", op, "class", class)
	}
	http.Error(w, class, status)
}

func (h *Handlers) readBody(w http.ResponseWriter, r *http.Request, op string) ([]byte, bool) {
	return h.readBodyLimit(w, r, op, h.lim().cfg.MaxBodyBytes)
}

func (h *Handlers) readBodyLimit(w http.ResponseWriter, r *http.Request, op string, limit int) ([]byte, bool) {
	if limit < 1 {
		limit = h.lim().cfg.MaxBodyBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, int64(limit))
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			h.reject(w, http.StatusBadRequest, op, "request too large")
			return nil, false
		}
		h.reject(w, http.StatusBadRequest, op, "invalid json")
		return nil, false
	}
	return body, true
}

func (h *Handlers) writeJSON(w http.ResponseWriter, status int, v any) {
	if status == 0 {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		h.logger.Error("encode response", "err", err)
	}
}

type peerRequest struct {
	Key          string `json:"key"`
	Address      string `json:"address"`
	State        string `json:"state"`
	Identity     string `json:"identity"`
	SessionToken string `json:"session_token"`
	MailboxKey   string `json:"mailbox_key"`
}

type peerResponse struct {
	Key      string `json:"key"`
	Address  string `json:"address"`
	State    string `json:"state"`
	Identity string `json:"identity"`
}

func (h *Handlers) handleUpsertPeer(w http.ResponseWriter, r *http.Request) {
	body, ok := h.readBody(w, r, "register")
	if !ok {
		return
	}
	var req peerRequest
	if err := json.Unmarshal(body, &req); err != nil {
		h.reject(w, http.StatusBadRequest, "register", "invalid json")
		return
	}
	if fault, ok := ValidateRegister(h.lim().cfg, req.Key, req.Address, req.State, req.Identity); !ok {
		h.reject(w, fault.Status, "register", fault.Phrase)
		return
	}
	token := req.SessionToken
	if token == "" {
		token = h.requestSession(r)
	}
	id, sessionMailbox, ok := h.acceptSession(w, token)
	if !ok {
		h.reject(w, http.StatusUnauthorized, "register", "unauthorized")
		return
	}
	if id != req.Key {
		h.reject(w, http.StatusForbidden, "register", "forbidden")
		return
	}
	if req.MailboxKey != "" && req.MailboxKey != sessionMailbox {
		h.reject(w, http.StatusForbidden, "register", "forbidden")
		return
	}
	if !h.lim().AllowKey(req.Key) {
		h.reject(w, http.StatusTooManyRequests, "register", "too many requests")
		return
	}

	if h.presence == nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if err := h.presence.UpsertPeerMailbox(r.Context(), req.Key, req.Address, req.State, req.Identity, sessionMailbox); err != nil {
		h.logger.Error("upsert failed", "err", err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	h.dropCachedPeer(r.Context(), req.Key)

	h.writeJSON(w, 0, map[string]bool{"ok": true})
}

func (h *Handlers) handleGetPeer(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if key == "" {
		h.reject(w, http.StatusBadRequest, "lookup", "missing key")
		return
	}
	if fault, ok := ValidateKey(h.lim().cfg, key); !ok {
		h.reject(w, fault.Status, "lookup", fault.Phrase)
		return
	}
	if _, ok := h.requireSession(w, r, "lookup"); !ok {
		return
	}
	if !h.lim().AllowKey(key) {
		h.reject(w, http.StatusTooManyRequests, "lookup", "too many requests")
		return
	}

	if h.requests != nil {
		if p, err := h.requests.GetPeer(r.Context(), key); err == nil && p != nil {
			if p.LastSeen == 0 || PeerStale(p.LastSeen, h.clock(), h.silenceWindow()) {
				h.dropCachedPeer(r.Context(), key)
			} else {
				h.writeJSON(w, 0, peerResponse{Key: p.Key, Address: p.Address, State: p.State, Identity: p.Identity})
				return
			}
		}
	}

	if h.presence == nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	addr, state, identity, seen, err := h.presence.GetPeer(r.Context(), key)
	if err != nil {
		if err.Error() == "peer not found" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		h.logger.Error("get peer failed", "err", err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}

	h.rememberPeer(r.Context(), key, peerResponse{Key: key, Address: addr, State: state, Identity: identity}, seen.Unix())

	h.writeJSON(w, 0, peerResponse{Key: key, Address: addr, State: state, Identity: identity})
}

func (h *Handlers) handleConnect(w http.ResponseWriter, r *http.Request) {
	body, ok := h.readBody(w, r, "connect")
	if !ok {
		return
	}
	var req connectBody
	if err := json.Unmarshal(body, &req); err != nil {
		h.reject(w, http.StatusBadRequest, "connect", "invalid json")
		return
	}
	if remote, ok := parseRemotePeer(req.ToKey); ok {
		if req.FromKey == "" || req.FromAddress == "" {
			h.reject(w, http.StatusBadRequest, "connect", "from_key, to_key, from_address required")
			return
		}
		if fault, ok := ValidateConnect(h.lim().cfg, req.FromKey, remote.PubKey, req.FromAddress); !ok {
			h.reject(w, fault.Status, "connect", fault.Phrase)
			return
		}
		h.handleFederatedConnect(w, r, req, remote)
		return
	}
	if strings.Contains(req.ToKey, "@") {
		h.reject(w, http.StatusBadRequest, "connect", "invalid key")
		return
	}
	if fault, ok := ValidateConnect(h.lim().cfg, req.FromKey, req.ToKey, req.FromAddress); !ok {
		h.reject(w, fault.Status, "connect", fault.Phrase)
		return
	}
	if _, ok := h.requireIdentity(w, r, "connect", req.FromKey); !ok {
		return
	}
	if !h.lim().AllowKey(req.FromKey, req.ToKey) {
		h.reject(w, http.StatusTooManyRequests, "connect", "too many requests")
		return
	}

	h.mu.Lock()
	if id := h.pendingIDLocked(req.FromKey, req.ToKey); id != "" {
		h.mu.Unlock()
		h.writeJSON(w, http.StatusOK, createdBody{RequestID: id, Status: "pending"})
		return
	}
	h.mu.Unlock()

	if h.presence == nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	_, _, fromIdentity, _, err := h.presence.GetPeer(r.Context(), req.FromKey)
	if err != nil {
		if err.Error() == "peer not found" {
			h.dropCachedPeer(r.Context(), req.FromKey)
			http.Error(w, "caller not found", http.StatusNotFound)
			return
		}
		if h.logger != nil {
			h.logger.Error("get caller failed", "err", err)
		}
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	_, state, toIdentity, _, err := h.presence.GetPeer(r.Context(), req.ToKey)
	if err != nil {
		if err.Error() == "peer not found" {
			h.dropCachedPeer(r.Context(), req.ToKey)
			http.Error(w, "target not found", http.StatusNotFound)
			return
		}
		if h.logger != nil {
			h.logger.Error("get target failed", "err", err)
		}
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if state != "available" {
		http.Error(w, "target not connectable", http.StatusConflict)
		return
	}
	if fromIdentity == "" || toIdentity == "" {
		http.Error(w, "identity required", http.StatusConflict)
		return
	}

	created := h.clock()
	lifetime := h.requestLifetime()
	cr := &ConnectRequest{
		ID:           uuid.NewString(),
		FromKey:      req.FromKey,
		FromAddress:  req.FromAddress,
		FromIdentity: fromIdentity,
		ToKey:        req.ToKey,
		ToIdentity:   toIdentity,
		Status:       "pending",
		Created:      created,
		expiresAt:    RequestDeadline(created, time.Time{}, false, lifetime),
	}

	h.mu.Lock()
	if id := h.pendingIDLocked(req.FromKey, req.ToKey); id != "" {
		h.mu.Unlock()
		h.writeJSON(w, http.StatusOK, createdBody{RequestID: id, Status: "pending"})
		return
	}
	if err := h.putRequest(r.Context(), cr, lifetime); err != nil {
		h.mu.Unlock()
		if h.logger != nil {
			h.logger.Error("store request", "err", err)
		}
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	h.insertLocked(cr)
	h.mu.Unlock()

	h.writeJSON(w, http.StatusCreated, createdBody{RequestID: cr.ID, Status: cr.Status})
}

func (h *Handlers) putRequest(ctx context.Context, cr *ConnectRequest, ttl time.Duration) error {
	if h.requests == nil {
		return nil
	}
	return h.requests.SetRequest(ctx, cr, ttl)
}

func (h *Handlers) pendingIDLocked(from, to string) string {
	now := h.clock()
	var best *ConnectRequest
	for _, cr := range h.byID {
		if cr == nil || cr.FromKey != from || cr.ToKey != to || cr.Status != "pending" {
			continue
		}
		if !RequestReadable(now, cr.expiresAt) {
			continue
		}
		if best == nil || cr.Created.Before(best.Created) {
			best = cr
		}
	}
	if best == nil {
		return ""
	}
	return best.ID
}

func (h *Handlers) insertLocked(cr *ConnectRequest) {
	if h.byID == nil {
		h.byID = make(map[string]*ConnectRequest)
	}
	h.byID[cr.ID] = cr
	h.byToKey[cr.ToKey] = append(h.byToKey[cr.ToKey], cr.ID)
}

type countResponse struct {
	Count int `json:"count"`
}

func (h *Handlers) handleCensusPeers(w http.ResponseWriter, r *http.Request) {
	h.serveCount(w, r, "count peers", func() (int, error) {
		if h.presence == nil {
			return 0, errors.New("no store")
		}
		return h.presence.CountLivePeers(r.Context(), h.clock(), h.silenceWindow())
	})
}

func (h *Handlers) handleCensusPending(w http.ResponseWriter, r *http.Request) {
	h.serveCount(w, r, "count pending", func() (int, error) {
		return h.pendingCount(), nil
	})
}

func (h *Handlers) serveCount(w http.ResponseWriter, r *http.Request, op string, count func() (int, error)) {
	if !h.census {
		h.reject(w, http.StatusNotFound, op, "not found")
		return
	}
	n, err := count()
	if err != nil {
		if h.logger != nil {
			h.logger.Error(op, "err", err)
		}
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	h.writeJSON(w, 0, countResponse{Count: n})
}

func (h *Handlers) pendingCount() int {
	now := h.clock()
	h.mu.RLock()
	defer h.mu.RUnlock()
	n := 0
	for _, cr := range h.byID {
		if cr != nil && cr.Status == "pending" && RequestReadable(now, cr.expiresAt) {
			n++
		}
	}
	return n
}

func (h *Handlers) handlePending(w http.ResponseWriter, r *http.Request) {
	id, ok := h.requireSession(w, r, "pending")
	if !ok {
		return
	}
	key := r.URL.Query().Get("key")
	if key == "" {
		h.reject(w, http.StatusBadRequest, "pending", "key query param required")
		return
	}
	if fault, ok := ValidateKey(h.lim().cfg, key); !ok {
		h.reject(w, fault.Status, "pending", fault.Phrase)
		return
	}
	if id != key {
		h.reject(w, http.StatusForbidden, "pending", "forbidden")
		return
	}
	if !h.lim().AllowKey(key) {
		h.reject(w, http.StatusTooManyRequests, "pending", "too many requests")
		return
	}

	now := h.clock()
	h.mu.Lock()
	ids := append([]string(nil), h.byToKey[key]...)
	out := make([]requestView, 0)
	var dropped []droppedRequest
	for _, id := range ids {
		cr := h.byID[id]
		if cr == nil {
			continue
		}
		if !RequestReadable(now, cr.expiresAt) {
			if item, ok := h.removeLocked(id); ok {
				dropped = append(dropped, item)
			}
			continue
		}
		if cr.Status == "pending" {
			out = append(out, requestViewOf(cr))
		}
	}
	h.mu.Unlock()
	h.forgetRequests(r.Context(), dropped)

	h.writeJSON(w, 0, out)
}

func (h *Handlers) handleAccept(w http.ResponseWriter, r *http.Request) {
	h.commitDecision(w, r, "accept")
}

func (h *Handlers) handleReject(w http.ResponseWriter, r *http.Request) {
	h.commitDecision(w, r, "reject")
}

func (h *Handlers) commitDecision(w http.ResponseWriter, r *http.Request, action string) {
	id := r.PathValue("id")
	if fault, ok := ValidateID(h.lim().cfg, id); !ok {
		h.reject(w, fault.Status, action, fault.Phrase)
		return
	}
	identity, sessionOK := h.sessionFromRequest(w, r)
	if !sessionOK {
		h.reject(w, http.StatusUnauthorized, action, "unauthorized")
		return
	}

	h.mu.Lock()
	cr, ok := h.byID[id]
	if !ok || !RequestReadable(h.clock(), cr.expiresAt) {
		item, removed := droppedRequest{}, false
		if ok {
			item, removed = h.removeLocked(id)
		}
		h.mu.Unlock()
		if removed {
			h.forgetRequests(r.Context(), []droppedRequest{item})
		}
		http.Error(w, "request not found", http.StatusNotFound)
		return
	}
	if cr.ToKey != "" && cr.ToKey != identity {
		h.mu.Unlock()
		h.reject(w, http.StatusForbidden, action, "forbidden")
		return
	}
	next, err := StepFrom(cr.Status, action)
	if err != nil {
		body := statusBody{Status: cr.Status}
		h.mu.Unlock()
		h.writeJSON(w, decisionHTTPStatus(err), body)
		return
	}
	now := h.clock()
	life := h.requestLifetime()
	updated := *cr
	updated.Status = next
	updated.expiresAt = RequestDeadline(cr.Created, now, true, life)
	if err := h.putRequest(r.Context(), &updated, life); err != nil {
		h.mu.Unlock()
		if h.logger != nil {
			h.logger.Error("store request", "err", err)
		}
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	cr.Status = updated.Status
	cr.expiresAt = updated.expiresAt
	h.mu.Unlock()
	if action == "reject" && h.logger != nil {
		h.logger.Info("request rejected")
	}
	h.writeJSON(w, http.StatusOK, statusBody{Status: next})
}

func decisionHTTPStatus(err error) int {
	switch {
	case err == nil:
		return http.StatusOK
	case errors.Is(err, ErrAlreadyResolved), errors.Is(err, ErrInvalidTransition):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

func (h *Handlers) handleRequestStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if fault, ok := ValidateID(h.lim().cfg, id); !ok {
		h.reject(w, fault.Status, "status", fault.Phrase)
		return
	}
	identity, sessionOK := h.sessionFromRequest(w, r)
	if !sessionOK {
		h.reject(w, http.StatusUnauthorized, "status", "unauthorized")
		return
	}

	h.mu.Lock()
	cr, ok := h.byID[id]
	if !ok || !RequestReadable(h.clock(), cr.expiresAt) {
		item, removed := droppedRequest{}, false
		if ok {
			item, removed = h.removeLocked(id)
		}
		h.mu.Unlock()
		if removed {
			h.forgetRequests(r.Context(), []droppedRequest{item})
		}
		http.Error(w, "request not found", http.StatusNotFound)
		return
	}
	if (cr.FromKey != "" || cr.ToKey != "") && cr.FromKey != identity && cr.ToKey != identity {
		h.mu.Unlock()
		h.reject(w, http.StatusForbidden, "status", "forbidden")
		return
	}
	needRefresh := cr.RemoteOrigin != "" && cr.Status == "pending"
	snapshot := *cr
	h.mu.Unlock()
	if needRefresh {
		h.refreshFederated(r.Context(), &snapshot)
		h.mu.Lock()
		if current := h.byID[id]; current != nil {
			snapshot = *current
		}
		h.mu.Unlock()
	}
	h.writeJSON(w, 0, requestViewOf(&snapshot))
}

func requestViewOf(cr *ConnectRequest) requestView {
	return requestView{
		RequestID:    cr.ID,
		FromKey:      cr.FromKey,
		FromAddress:  cr.FromAddress,
		FromIdentity: cr.FromIdentity,
		ToKey:        cr.ToKey,
		ToIdentity:   cr.ToIdentity,
		Status:       cr.Status,
		Created:      cr.Created,
		FromOrigin:   cr.FromOrigin,
	}
}

type droppedRequest struct {
	id    string
	toKey string
}

func (h *Handlers) removeLocked(id string) (droppedRequest, bool) {
	cr := h.byID[id]
	delete(h.byID, id)
	h.clearPunch(id)
	h.clearICE(id)
	if cr == nil {
		return droppedRequest{}, false
	}
	ids := h.byToKey[cr.ToKey]
	dst := 0
	for _, other := range ids {
		if other != id {
			ids[dst] = other
			dst++
		}
	}
	if dst == 0 {
		delete(h.byToKey, cr.ToKey)
	} else {
		h.byToKey[cr.ToKey] = ids[:dst]
	}
	return droppedRequest{id: id, toKey: cr.ToKey}, true
}

func (h *Handlers) forgetRequests(ctx context.Context, dropped []droppedRequest) {
	if h.requests == nil || len(dropped) == 0 {
		return
	}
	for _, item := range dropped {
		_ = h.requests.DelRequest(ctx, item.id, item.toKey)
	}
}

func (h *Handlers) dropCachedPeer(ctx context.Context, key string) {
	if h.requests == nil {
		return
	}
	_ = h.requests.DelPeer(ctx, key)
}

func (h *Handlers) rememberPeer(ctx context.Context, key string, p peerResponse, lastSeen int64) {
	if h.requests == nil {
		return
	}
	_ = h.requests.SetPeer(ctx, key, p, lastSeen, h.silenceWindow())
}

// applyStored copies still-readable stored requests into the maps.
// A past deadline is returned so the caller can delete it after releasing h.mu.
// It does not call Redis.
func (h *Handlers) applyStored(records []storedRequest) (inserted, skipped int, drops []droppedRequest) {
	now := h.clock()
	life := h.requestLifetime()
	ready := make([]*ConnectRequest, 0, len(records))
	for i := range records {
		rec := &records[i]
		deadline, keep, skip, drop := classifyStored(rec, now, life)
		if skip {
			skipped++
			continue
		}
		if drop {
			if rec.ID != "" {
				drops = append(drops, droppedRequest{id: rec.ID, toKey: rec.ToKey})
			}
			continue
		}
		if !keep {
			continue
		}
		cp := new(ConnectRequest)
		*cp = rec.ConnectRequest
		cp.expiresAt = deadline
		ready = append(ready, cp)
	}
	h.mu.Lock()
	if h.byID == nil {
		h.byID = make(map[string]*ConnectRequest)
	}
	if h.byToKey == nil {
		h.byToKey = make(map[string][]string)
	}
	for _, cr := range ready {
		if _, exists := h.byID[cr.ID]; exists {
			h.byID[cr.ID] = cr
			continue
		}
		h.byID[cr.ID] = cr
		h.byToKey[cr.ToKey] = append(h.byToKey[cr.ToKey], cr.ID)
		inserted++
	}
	h.mu.Unlock()
	if inserted > 0 && h.logger != nil {
		h.logger.Info("restored requests", "count", inserted)
	}
	if skipped > 0 && h.logger != nil {
		h.logger.Info("pending restore skipped", "count", skipped)
	}
	return inserted, skipped, drops
}

func classifyStored(rec *storedRequest, now time.Time, life time.Duration) (deadline time.Time, keep, skip, drop bool) {
	switch rec.Status {
	case "pending":
		deadline = rec.ExpiresAt
		if deadline.IsZero() {
			deadline = RequestDeadline(rec.Created, time.Time{}, false, life)
		}
	case "accepted", "rejected":
		if rec.ExpiresAt.IsZero() {
			return time.Time{}, false, true, false
		}
		deadline = rec.ExpiresAt
	default:
		return time.Time{}, false, false, false
	}
	if !RequestReadable(now, deadline) {
		return deadline, false, false, true
	}
	return deadline, true, false, false
}

// LoadRequests fills byID and byToKey from the shared pending store.
// A nil cache does not scan. A failed scan leaves both maps empty.
func (h *Handlers) LoadRequests(ctx context.Context) error {
	if h == nil || h.requests == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	records, skipped, err := h.requests.Load(ctx)
	if err != nil {
		h.mu.Lock()
		h.byID = make(map[string]*ConnectRequest)
		h.byToKey = make(map[string][]string)
		h.mu.Unlock()
		if h.logger != nil {
			h.logger.Info("pending store unavailable, continuing without restore")
		}
		return err
	}
	_, _, drops := h.applyStored(records)
	h.forgetRequests(ctx, drops)
	if skipped > 0 && h.logger != nil {
		h.logger.Info("pending restore skipped", "count", skipped)
	}
	return nil
}

// pruneOnce drops expired in-process requests and stale peer rows.
// It does not accept or reject a request, and it does not log keys.
func (h *Handlers) pruneOnce(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := h.clock()
	h.mu.Lock()
	targets := make([]string, 0, len(h.byToKey))
	for key := range h.byToKey {
		targets = append(targets, key)
	}
	var drop []string
	for id, cr := range h.byID {
		if cr == nil || !RequestReadable(now, cr.expiresAt) {
			drop = append(drop, id)
		}
	}
	var dropped []droppedRequest
	for _, id := range drop {
		if item, ok := h.removeLocked(id); ok {
			dropped = append(dropped, item)
		}
	}
	h.mu.Unlock()
	h.forgetRequests(ctx, dropped)

	if len(drop) > 0 && h.logger != nil {
		h.logger.Info("pruned requests", "count", len(drop))
	}

	var peerRemoved int
	if h.presence != nil {
		keys, err := h.presence.Prune(ctx, now, h.silenceWindow())
		if err != nil {
			if h.logger != nil {
				h.logger.Error("prune failed", "err", err)
			}
		} else {
			peerRemoved = len(keys)
			for _, key := range keys {
				h.dropCachedPeer(ctx, key)
			}
		}
	}
	if peerRemoved > 0 && h.logger != nil {
		h.logger.Info("pruned peers", "count", peerRemoved)
	}
	if h.requests != nil {
		for _, key := range targets {
			_, _ = h.requests.PendingIDs(ctx, key)
		}
	}
}

// StartPrune deletes expired requests and stale peers until ctx is cancelled.
// The returned function waits until the loop has stopped.
func (h *Handlers) StartPrune(ctx context.Context, every time.Duration) func() {
	if every <= 0 {
		every = time.Second
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.pruneOnce(context.Background())
			}
		}
	}()
	return func() { <-done }
}
