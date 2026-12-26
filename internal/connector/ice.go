package connector

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	iceMaxCandidates    = 64
	iceMaxCandidateLen  = 512
	iceMaxUfragLen      = 256
	iceMaxPwdLen        = 256
	iceSignalTTLDefault = 2 * time.Minute
)

// ICESignal is one peer's ICE credentials and candidates for a request.
// The connector stores these in memory only. It never stores chat content.
type ICESignal struct {
	Ufrag      string   `json:"ufrag"`
	Pwd        string   `json:"pwd"`
	Candidates []string `json:"candidates"`
}

type iceSide struct {
	ufrag      string
	pwd        string
	candidates []string
	seen       map[string]struct{}
}

type iceNote struct {
	sides   map[string]*iceSide
	expires time.Time
}

type iceBook struct {
	byReq map[string]*iceNote
}

func (h *Handlers) ices() *iceBook {
	if h.ice == nil {
		h.ice = &iceBook{byReq: map[string]*iceNote{}}
	}
	return h.ice
}

func (h *Handlers) iceTTL() time.Duration {
	life := h.requestLifetime()
	if life <= 0 || life > iceSignalTTLDefault {
		return iceSignalTTLDefault
	}
	return life
}

func (h *Handlers) clearICE(id string) {
	if h == nil || id == "" {
		return
	}
	h.iceMu.Lock()
	defer h.iceMu.Unlock()
	if h.ice != nil {
		delete(h.ice.byReq, id)
	}
}

func (h *Handlers) handleICE(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if fault, ok := ValidateID(h.lim().cfg, id); !ok {
		h.reject(w, fault.Status, "ice", fault.Phrase)
		return
	}
	identity, ok := h.requireSession(w, r, "ice")
	if !ok {
		return
	}
	if !h.lim().AllowKey(identity) {
		h.reject(w, http.StatusTooManyRequests, "ice", "too many requests")
		return
	}
	h.mu.Lock()
	cr, found := h.byID[id]
	readable := found && cr != nil && RequestReadable(h.clock(), cr.expiresAt)
	status := ""
	fromKey, toKey := "", ""
	if readable {
		status = cr.Status
		fromKey, toKey = cr.FromKey, cr.ToKey
	}
	h.mu.Unlock()
	if readable && identity != fromKey && identity != toKey {
		h.reject(w, http.StatusForbidden, "ice", "forbidden")
		return
	}
	if !readable {
		h.clearICE(id)
		http.Error(w, "request not found", http.StatusNotFound)
		return
	}
	if status != "accepted" {
		h.reject(w, http.StatusConflict, "ice", "request not accepted")
		return
	}
	switch r.Method {
	case http.MethodPost:
		h.postICE(w, r, id, identity)
	case http.MethodGet:
		h.getICEFederated(w, r, id, identity, fromKey, toKey)
	default:
		h.reject(w, http.StatusMethodNotAllowed, "ice", "method not allowed")
	}
}

func (h *Handlers) postICE(w http.ResponseWriter, r *http.Request, id, identity string) {
	body, ok := h.readBody(w, r, "ice")
	if !ok {
		return
	}
	var in ICESignal
	if err := json.Unmarshal(body, &in); err != nil {
		h.reject(w, http.StatusBadRequest, "ice", "invalid ice signal")
		return
	}
	if err := validateICESignal(in); err != nil {
		h.reject(w, http.StatusBadRequest, "ice", "invalid ice signal")
		return
	}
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
			h.reject(w, http.StatusBadRequest, "ice", "too many ice candidates")
			return
		}
		side.seen[cand] = struct{}{}
		side.candidates = append(side.candidates, cand)
	}
	note.expires = h.clock().Add(h.iceTTL())
	h.mu.RLock()
	cr := h.byID[id]
	var snapshot *ConnectRequest
	if cr != nil {
		cp := *cr
		snapshot = &cp
	}
	h.mu.RUnlock()
	if federatedRequest(snapshot) {
		h.relayFederatedICE(r.Context(), snapshot, identity, iceSignalOf(side))
	}
	h.writeJSON(w, http.StatusOK, iceSignalOf(side))
}

func (h *Handlers) getICEFederated(w http.ResponseWriter, r *http.Request, id, identity, fromKey, toKey string) {
	h.mu.RLock()
	cr := h.byID[id]
	var snapshot *ConnectRequest
	if cr != nil {
		cp := *cr
		snapshot = &cp
	}
	h.mu.RUnlock()
	if federatedRequest(snapshot) {
		if got, ok := h.fetchFederatedICE(r.Context(), snapshot, identity); ok {
			h.writeJSON(w, http.StatusOK, got)
			return
		}
	}
	h.getICE(w, id, identity, fromKey, toKey)
}

func (h *Handlers) getICE(w http.ResponseWriter, id, identity, fromKey, toKey string) {
	peer := fromKey
	if identity == fromKey {
		peer = toKey
	}
	h.iceMu.Lock()
	defer h.iceMu.Unlock()
	h.sweepICELocked()
	var side *iceSide
	if note := h.ices().byReq[id]; note != nil {
		side = note.sides[peer]
	}
	h.writeJSON(w, http.StatusOK, iceSignalOf(side))
}

func (h *Handlers) sweepICELocked() {
	if h.ice == nil {
		return
	}
	now := h.clock()
	for id, note := range h.ice.byReq {
		if note == nil || !now.Before(note.expires) {
			delete(h.ice.byReq, id)
		}
	}
}

func iceSignalOf(side *iceSide) ICESignal {
	if side == nil {
		return ICESignal{Candidates: []string{}}
	}
	out := ICESignal{
		Ufrag:      side.ufrag,
		Pwd:        side.pwd,
		Candidates: append([]string(nil), side.candidates...),
	}
	if out.Candidates == nil {
		out.Candidates = []string{}
	}
	return out
}

func validateICESignal(in ICESignal) error {
	if in.Ufrag != "" && !validICEToken(in.Ufrag, iceMaxUfragLen) {
		return errICESignal
	}
	if in.Pwd != "" && !validICEToken(in.Pwd, iceMaxPwdLen) {
		return errICESignal
	}
	if len(in.Candidates) > iceMaxCandidates {
		return errICESignal
	}
	for _, cand := range in.Candidates {
		if !validICECandidate(cand) {
			return errICESignal
		}
	}
	if in.Ufrag == "" && in.Pwd == "" && len(in.Candidates) == 0 {
		return errICESignal
	}
	return nil
}

func validICEToken(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func validICECandidate(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > iceMaxCandidateLen || !utf8.ValidString(s) {
		return false
	}
	if strings.ContainsAny(s, "\r\n") {
		return false
	}
	return strings.Contains(s, " typ ")
}

var errICESignal = errString("invalid ice signal")
