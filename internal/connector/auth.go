package connector

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Aryagorjipour/surface/pkg/mailboxclient"
	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/google/uuid"
)

const (
	challengeTTL     = 60 * time.Second
	sessionTTL       = 5 * time.Minute
	sessionGrace     = 30 * time.Second
	maxChallenges    = 4096
	maxRotatedTokens = 16384
	sessionMACLabel  = "surface-session-v1"
	sessionTokenSep  = "."
	// SessionHeader carries the short-lived per-identity session token.
	SessionHeader = "X-Surface-Session"
	// MailboxKeyHeader carries the mailbox public key that owns a slot or drop.
	MailboxKeyHeader = "X-Surface-Mailbox-Key"
	// SessionRotateHeader returns a fresh session token after half-life.
	SessionRotateHeader = "Surface-Session-Token"
	// SessionRotateExpHeader returns the rotated token expiry as RFC3339.
	SessionRotateExpHeader = "Surface-Session-Expires"
)

type challenge struct {
	id        string
	nonce     string
	clientPub string
	priv      *ecdh.PrivateKey
	expires   time.Time
}

type challengeBook struct {
	mu    sync.Mutex
	byID  map[string]*challenge
	now   func() time.Time
	ttl   time.Duration
	limit int
}

func newChallengeBook() *challengeBook {
	return &challengeBook{
		byID:  make(map[string]*challenge),
		ttl:   challengeTTL,
		limit: maxChallenges,
	}
}

func (b *challengeBook) clock() time.Time {
	if b == nil || b.now == nil {
		return time.Now()
	}
	return b.now()
}

func (b *challengeBook) setNow(now func() time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.now = now
	b.mu.Unlock()
}

func (b *challengeBook) sweepLocked(now time.Time) {
	for id, ch := range b.byID {
		if ch == nil || !now.Before(ch.expires) {
			delete(b.byID, id)
		}
	}
}

func (b *challengeBook) issue(clientPub string) (*challenge, error) {
	if b == nil {
		return nil, errAuthUnavailable
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err := session.NewChallengeNonce()
	if err != nil {
		return nil, err
	}
	now := b.clock()
	ch := &challenge{
		id:        uuid.NewString(),
		nonce:     base64.RawURLEncoding.EncodeToString(raw),
		clientPub: clientPub,
		priv:      priv,
		expires:   now.Add(b.ttl),
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked(now)
	if len(b.byID) >= b.limit {
		return nil, errAuthBusy
	}
	b.byID[ch.id] = ch
	return ch, nil
}

func (b *challengeBook) take(id string) *challenge {
	if b == nil || id == "" {
		return nil
	}
	now := b.clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := b.byID[id]
	delete(b.byID, id)
	if ch == nil || !now.Before(ch.expires) {
		return nil
	}
	return ch
}

type authError string

func (e authError) Error() string { return string(e) }

const (
	errAuthUnavailable authError = "auth unavailable"
	errAuthBusy        authError = "too many requests"
)

func newSessionSecret() ([]byte, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	return secret, nil
}

func issueSessionToken(secret []byte, clientPub string, exp time.Time) string {
	return issueSessionTokenMailbox(secret, clientPub, "", exp)
}

func issueSessionTokenMailbox(secret []byte, clientPub, mailboxKey string, exp time.Time) string {
	payload := clientPub + sessionTokenSep + strconv.FormatInt(exp.Unix(), 10) + sessionTokenSep + mailboxKey
	mac := sessionMAC(secret, payload)
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + sessionTokenSep + base64.RawURLEncoding.EncodeToString(mac)
}

func sessionMAC(secret []byte, payload string) []byte {
	m := hmac.New(sha256.New, secret)
	_, _ = m.Write([]byte(sessionMACLabel))
	_, _ = m.Write([]byte{0})
	_, _ = m.Write([]byte(payload))
	return m.Sum(nil)
}

func parseSession(secret []byte, token string, now time.Time) (string, string, bool) {
	pub, mailbox, _, ok := parseSessionExp(secret, token, now)
	return pub, mailbox, ok
}

func parseSessionExp(secret []byte, token string, now time.Time) (string, string, time.Time, bool) {
	if len(secret) == 0 || token == "" {
		return "", "", time.Time{}, false
	}
	payloadB64, macB64, ok := strings.Cut(token, sessionTokenSep)
	if !ok || payloadB64 == "" || macB64 == "" || strings.Contains(macB64, sessionTokenSep) {
		return "", "", time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return "", "", time.Time{}, false
	}
	gotMAC, err := base64.RawURLEncoding.DecodeString(macB64)
	if err != nil || len(gotMAC) != sha256.Size {
		return "", "", time.Time{}, false
	}
	wantMAC := sessionMAC(secret, string(payload))
	if !hmac.Equal(wantMAC, gotMAC) {
		return "", "", time.Time{}, false
	}
	pub, rest, ok := strings.Cut(string(payload), sessionTokenSep)
	if !ok || pub == "" || !session.ValidPublic(pub) {
		return "", "", time.Time{}, false
	}
	expText, mailboxKey, _ := strings.Cut(rest, sessionTokenSep)
	expUnix, err := strconv.ParseInt(expText, 10, 64)
	if err != nil {
		return "", "", time.Time{}, false
	}
	exp := time.Unix(expUnix, 0)
	if !now.Before(exp) {
		return "", "", time.Time{}, false
	}
	if mailboxKey != "" {
		if _, err := mailboxclient.ParseRecipientKey(mailboxKey); err != nil {
			return "", "", time.Time{}, false
		}
	}
	return pub, mailboxKey, exp, true
}

type challengeRequest struct {
	PublicKey string `json:"public_key"`
}

type challengeResponse struct {
	ChallengeID     string    `json:"challenge_id"`
	Nonce           string    `json:"nonce"`
	ServerPublicKey string    `json:"server_public_key"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type verifyRequest struct {
	ChallengeID  string `json:"challenge_id"`
	PublicKey    string `json:"public_key"`
	Proof        string `json:"proof"`
	MailboxKey   string `json:"mailbox_key"`
	MailboxProof string `json:"mailbox_proof"`
}

type verifyResponse struct {
	SessionToken string    `json:"session_token"`
	PublicKey    string    `json:"public_key"`
	MailboxKey   string    `json:"mailbox_key,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
}

func (h *Handlers) ensureAuth() {
	if h == nil {
		return
	}
	h.authOnce.Do(func() {
		if h.challenges == nil {
			h.challenges = newChallengeBook()
		}
		if h.rotated == nil {
			h.rotated = newRotatedBook()
		}
		if len(h.sessionSecret) == 0 {
			secret, err := newSessionSecret()
			if err != nil {
				h.sessionSecret = make([]byte, 32)
				_, _ = rand.Read(h.sessionSecret)
				return
			}
			h.sessionSecret = secret
		}
	})
}

func (h *Handlers) handleChallenge(w http.ResponseWriter, r *http.Request) {
	body, ok := h.readBody(w, r, "challenge")
	if !ok {
		return
	}
	var req challengeRequest
	if err := json.Unmarshal(body, &req); err != nil {
		h.reject(w, http.StatusBadRequest, "challenge", "invalid json")
		return
	}
	if !session.ValidPublic(req.PublicKey) {
		h.reject(w, http.StatusBadRequest, "challenge", "invalid key")
		return
	}
	h.ensureAuth()
	ch, err := h.challenges.issue(req.PublicKey)
	if err != nil {
		if err == errAuthBusy {
			h.reject(w, http.StatusTooManyRequests, "challenge", "too many requests")
			return
		}
		if h.logger != nil {
			h.logger.Error("challenge", "err", err)
		}
		http.Error(w, "auth error", http.StatusInternalServerError)
		return
	}
	h.writeJSON(w, 0, challengeResponse{
		ChallengeID:     ch.id,
		Nonce:           ch.nonce,
		ServerPublicKey: session.PublicText(ch.priv.PublicKey()),
		ExpiresAt:       ch.expires.UTC(),
	})
}

func (h *Handlers) handleVerify(w http.ResponseWriter, r *http.Request) {
	body, ok := h.readBody(w, r, "verify")
	if !ok {
		return
	}
	var req verifyRequest
	if err := json.Unmarshal(body, &req); err != nil {
		h.reject(w, http.StatusBadRequest, "verify", "invalid json")
		return
	}
	if req.ChallengeID == "" || req.PublicKey == "" || req.Proof == "" {
		h.reject(w, http.StatusBadRequest, "verify", "challenge_id, public_key, proof required")
		return
	}
	if !session.ValidPublic(req.PublicKey) {
		h.reject(w, http.StatusBadRequest, "verify", "invalid key")
		return
	}
	h.ensureAuth()
	ch := h.challenges.take(req.ChallengeID)
	if ch == nil || ch.clientPub != req.PublicKey || !session.CheckChallenge(ch.priv, req.PublicKey, ch.id, ch.nonce, req.Proof) {
		h.reject(w, http.StatusForbidden, "verify", "forbidden")
		return
	}
	mailboxKey := ""
	if req.MailboxKey != "" || req.MailboxProof != "" {
		parsed, err := mailboxclient.ParseRecipientKey(req.MailboxKey)
		if err != nil || req.MailboxProof == "" || !session.CheckMailboxChallenge(ch.priv, parsed.PublicKey(), ch.id, ch.nonce, req.PublicKey, req.MailboxKey, req.MailboxProof) {
			h.reject(w, http.StatusForbidden, "verify", "forbidden")
			return
		}
		mailboxKey = req.MailboxKey
	}
	if !h.lim().AllowKey(req.PublicKey) {
		h.reject(w, http.StatusTooManyRequests, "verify", "too many requests")
		return
	}
	exp := h.clock().Add(sessionTTL)
	token := issueSessionTokenMailbox(h.sessionSecret, req.PublicKey, mailboxKey, exp)
	h.writeJSON(w, 0, verifyResponse{
		SessionToken: token,
		PublicKey:    req.PublicKey,
		MailboxKey:   mailboxKey,
		ExpiresAt:    exp.UTC(),
	})
}

func (h *Handlers) requestSession(r *http.Request) string {
	if r == nil {
		return ""
	}
	return strings.TrimSpace(r.Header.Get(SessionHeader))
}

func (h *Handlers) sessionFromRequest(w http.ResponseWriter, r *http.Request) (string, bool) {
	id, _, ok := h.acceptSession(w, h.requestSession(r))
	return id, ok
}

func (h *Handlers) sessionMailbox(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	return h.acceptSession(w, h.requestSession(r))
}

func (h *Handlers) requireSession(w http.ResponseWriter, r *http.Request, op string) (string, bool) {
	id, ok := h.sessionFromRequest(w, r)
	if !ok {
		h.reject(w, http.StatusUnauthorized, op, "unauthorized")
		return "", false
	}
	return id, true
}

func (h *Handlers) acceptSession(w http.ResponseWriter, token string) (string, string, bool) {
	h.ensureAuth()
	now := h.clock()
	pub, mailbox, exp, ok := parseSessionExp(h.sessionSecret, token, now)
	if !ok {
		return "", "", false
	}
	id := sessionTokenID(token)
	if rec, found := h.rotated.lookup(id, now); found {
		if !now.Before(rec.graceUntil) {
			return "", "", false
		}
		h.writeRotated(w, rec.next, rec.nextExp)
		return pub, mailbox, true
	}
	if !now.Before(exp.Add(-sessionTTL / 2)) {
		nextExp := now.Add(sessionTTL)
		next := issueSessionTokenMailbox(h.sessionSecret, pub, mailbox, nextExp)
		if h.rotated.remember(id, rotatedRec{
			graceUntil: now.Add(sessionGrace),
			expires:    exp,
			next:       next,
			nextExp:    nextExp,
		}, now) {
			h.writeRotated(w, next, nextExp)
		} else {
			h.logRotationPaused(now)
		}
	}
	return pub, mailbox, true
}

func (h *Handlers) logRotationPaused(now time.Time) {
	if h == nil || h.logger == nil || h.rotated == nil {
		return
	}
	if !h.rotated.shouldLogPause(now) {
		return
	}
	h.logger.Info("session rotation paused", "reason", "rotated token book full")
}

func (h *Handlers) writeRotated(w http.ResponseWriter, token string, exp time.Time) {
	if w == nil || token == "" {
		return
	}
	w.Header().Set(SessionRotateHeader, token)
	w.Header().Set(SessionRotateExpHeader, exp.UTC().Format(time.RFC3339))
}

func sessionTokenID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type rotatedRec struct {
	graceUntil time.Time
	expires    time.Time
	next       string
	nextExp    time.Time
}

type rotatedBook struct {
	mu           sync.Mutex
	byID         map[string]rotatedRec
	lastSweep    time.Time
	lastPauseLog time.Time
}

func newRotatedBook() *rotatedBook {
	return &rotatedBook{byID: make(map[string]rotatedRec)}
}

func (b *rotatedBook) lookup(id string, now time.Time) (rotatedRec, bool) {
	if b == nil || id == "" {
		return rotatedRec{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked(now)
	rec, ok := b.byID[id]
	return rec, ok
}

func (b *rotatedBook) remember(id string, rec rotatedRec, now time.Time) bool {
	if b == nil || id == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked(now)
	if _, exists := b.byID[id]; !exists && len(b.byID) >= maxRotatedTokens {
		return false
	}
	b.byID[id] = rec
	return true
}

func (b *rotatedBook) shouldLogPause(now time.Time) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.lastPauseLog.IsZero() && !now.Before(b.lastPauseLog) && now.Sub(b.lastPauseLog) < time.Second {
		return false
	}
	b.lastPauseLog = now
	return true
}

func (b *rotatedBook) sweepLocked(now time.Time) {
	if !b.lastSweep.IsZero() && !now.Before(b.lastSweep) && now.Sub(b.lastSweep) < time.Second {
		return
	}
	b.lastSweep = now
	for id, rec := range b.byID {
		if !now.Before(rec.expires) {
			delete(b.byID, id)
		}
	}
}

func (h *Handlers) requireIdentity(w http.ResponseWriter, r *http.Request, op, want string) (string, bool) {
	id, ok := h.requireSession(w, r, op)
	if !ok {
		return "", false
	}
	if want == "" || id != want {
		h.reject(w, http.StatusForbidden, op, "forbidden")
		return "", false
	}
	return id, true
}
