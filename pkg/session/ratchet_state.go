package session

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
)

// RatchetState is the persistable private state of a [Ratchet].
type RatchetState struct {
	DHS      string         `json:"dhs"`
	DHR      string         `json:"dhr,omitempty"`
	RK       string         `json:"rk"`
	CKS      string         `json:"cks,omitempty"`
	CKR      string         `json:"ckr,omitempty"`
	NS       uint32         `json:"ns"`
	NR       uint32         `json:"nr"`
	PN       uint32         `json:"pn"`
	Skipped  []SkippedState `json:"skipped,omitempty"`
	AD       string         `json:"ad,omitempty"`
	MaxSkip  int            `json:"max_skip"`
	MaxStore int            `json:"max_store"`
}

// SkippedState is one stored skipped message key.
type SkippedState struct {
	DH string `json:"dh"`
	N  uint32 `json:"n"`
	MK string `json:"mk"`
}

// MarshalState serializes this ratchet for local persistence.
func (r *Ratchet) MarshalState() ([]byte, error) {
	if r == nil {
		return nil, ErrRefused
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	state, err := r.snapshotLocked()
	if err != nil {
		return nil, err
	}
	return json.Marshal(state)
}

// UnmarshalState restores a ratchet from [Ratchet.MarshalState].
func UnmarshalState(raw []byte) (*Ratchet, error) {
	var state RatchetState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, ErrRefused
	}
	return RestoreRatchet(state)
}

// Snapshot copies the ratchet into a serializable state value.
func (r *Ratchet) Snapshot() (RatchetState, error) {
	if r == nil {
		return RatchetState{}, ErrRefused
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.snapshotLocked()
}

func (r *Ratchet) snapshotLocked() (RatchetState, error) {
	if r.dhs == nil || len(r.rk) != 32 {
		return RatchetState{}, ErrRefused
	}
	state := RatchetState{
		DHS:      base64.RawURLEncoding.EncodeToString(r.dhs.Bytes()),
		RK:       base64.RawURLEncoding.EncodeToString(r.rk),
		NS:       r.ns,
		NR:       r.nr,
		PN:       r.pn,
		MaxSkip:  r.maxSkip,
		MaxStore: r.maxStore,
	}
	if len(r.dhr) > 0 {
		state.DHR = base64.RawURLEncoding.EncodeToString(r.dhr)
	}
	if len(r.cks) > 0 {
		state.CKS = base64.RawURLEncoding.EncodeToString(r.cks)
	}
	if len(r.ckr) > 0 {
		state.CKR = base64.RawURLEncoding.EncodeToString(r.ckr)
	}
	if len(r.ad) > 0 {
		state.AD = base64.RawURLEncoding.EncodeToString(r.ad)
	}
	for key, mk := range r.skipped {
		state.Skipped = append(state.Skipped, SkippedState{
			DH: base64.RawURLEncoding.EncodeToString(key.dh[:]),
			N:  key.n,
			MK: base64.RawURLEncoding.EncodeToString(mk),
		})
	}
	return state, nil
}

// RestoreRatchet rebuilds a ratchet from a snapshot.
func RestoreRatchet(state RatchetState) (*Ratchet, error) {
	dhsRaw, err := decodeStateBytes(state.DHS, 32)
	if err != nil {
		return nil, err
	}
	dhs, err := ecdh.X25519().NewPrivateKey(dhsRaw)
	if err != nil {
		return nil, ErrRefused
	}
	rk, err := decodeStateBytes(state.RK, 32)
	if err != nil {
		return nil, err
	}
	var dhr, cks, ckr, ad []byte
	if state.DHR != "" {
		dhr, err = decodeStateBytes(state.DHR, 32)
		if err != nil {
			return nil, err
		}
	}
	if state.CKS != "" {
		cks, err = decodeStateBytes(state.CKS, 32)
		if err != nil {
			return nil, err
		}
	}
	if state.CKR != "" {
		ckr, err = decodeStateBytes(state.CKR, 32)
		if err != nil {
			return nil, err
		}
	}
	if state.AD != "" {
		ad, err = decodeStateAny(state.AD)
		if err != nil {
			return nil, err
		}
	}
	out := newRatchet(dhs, dhr, rk, cks, ckr, ad, RatchetConfig{
		MaxSkip:          state.MaxSkip,
		MaxStoredSkipped: state.MaxStore,
	})
	out.ns = state.NS
	out.nr = state.NR
	out.pn = state.PN
	for _, item := range state.Skipped {
		dh, err := decodeStateBytes(item.DH, 32)
		if err != nil {
			return nil, err
		}
		mk, err := decodeStateBytes(item.MK, 32)
		if err != nil {
			return nil, err
		}
		var key skippedKey
		copy(key.dh[:], dh)
		key.n = item.N
		out.skipped[key] = mk
	}
	return out, nil
}

func decodeStateBytes(text string, n int) ([]byte, error) {
	raw, err := decodeStateAny(text)
	if err != nil || len(raw) != n {
		return nil, ErrRefused
	}
	return raw, nil
}

func decodeStateAny(text string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return nil, ErrRefused
	}
	return raw, nil
}
