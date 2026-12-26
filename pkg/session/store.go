package session

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
)

// PreKeySnapshot is the persistable private state of a [PreKeyStore].
type PreKeySnapshot struct {
	CurrentSP uint32            `json:"current_sp"`
	NextSPK   uint32            `json:"next_spk"`
	NextOPK   uint32            `json:"next_opk"`
	Signed    map[uint32]string `json:"signed"`
	OneTime   map[uint32]string `json:"one_time"`
	Consumed  []uint32          `json:"consumed"`
	CurrentPQ uint32            `json:"current_pq,omitempty"`
	NextPQ    uint32            `json:"next_pq,omitempty"`
	PQSigned  map[uint32]string `json:"pq_signed,omitempty"`
}

// Snapshot copies the store's private prekeys for local persistence.
func (s *PreKeyStore) Snapshot() (PreKeySnapshot, error) {
	if s == nil {
		return PreKeySnapshot{}, ErrRefused
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := PreKeySnapshot{
		CurrentSP: s.currentSP,
		NextSPK:   s.nextSPK,
		NextOPK:   s.nextOPK,
		Signed:    make(map[uint32]string, len(s.signed)),
		OneTime:   make(map[uint32]string, len(s.oneTime)),
		CurrentPQ: s.currentPQ,
		NextPQ:    s.nextPQ,
		PQSigned:  make(map[uint32]string, len(s.pqSigned)),
	}
	for id, priv := range s.signed {
		if priv == nil {
			continue
		}
		snap.Signed[id] = base64.RawURLEncoding.EncodeToString(priv.Bytes())
	}
	for id, priv := range s.oneTime {
		if priv == nil {
			continue
		}
		snap.OneTime[id] = base64.RawURLEncoding.EncodeToString(priv.Bytes())
	}
	for id := range s.consumed {
		snap.Consumed = append(snap.Consumed, id)
	}
	for id, dk := range s.pqSigned {
		if dk == nil {
			continue
		}
		snap.PQSigned[id] = base64.RawURLEncoding.EncodeToString(dk.Bytes())
	}
	return snap, nil
}

// RestorePreKeyStore rebuilds a store from identity and a snapshot.
func RestorePreKeyStore(identity *Identity, snap PreKeySnapshot) (*PreKeyStore, error) {
	store, err := NewPreKeyStore(identity)
	if err != nil {
		return nil, err
	}
	if snap.NextSPK == 0 {
		snap.NextSPK = 1
	}
	if snap.NextOPK == 0 {
		snap.NextOPK = 1
	}
	if snap.NextPQ == 0 {
		snap.NextPQ = 1
	}
	store.currentSP = snap.CurrentSP
	store.nextSPK = snap.NextSPK
	store.nextOPK = snap.NextOPK
	store.currentPQ = snap.CurrentPQ
	store.nextPQ = snap.NextPQ
	for id, text := range snap.Signed {
		priv, err := privateFromText(text)
		if err != nil {
			return nil, err
		}
		store.signed[id] = priv
	}
	for id, text := range snap.OneTime {
		priv, err := privateFromText(text)
		if err != nil {
			return nil, err
		}
		store.oneTime[id] = priv
	}
	for _, id := range snap.Consumed {
		store.consumed[id] = struct{}{}
	}
	for id, text := range snap.PQSigned {
		dk, err := pqPrivateFromText(text)
		if err != nil {
			return nil, err
		}
		store.pqSigned[id] = dk
	}
	if store.currentSP != 0 && store.signed[store.currentSP] == nil {
		return nil, ErrUnknownPreKey
	}
	if store.currentPQ != 0 && store.pqSigned[store.currentPQ] == nil {
		return nil, ErrUnknownPreKey
	}
	return store, nil
}

func pqPrivateFromText(text string) (*mlkem.DecapsulationKey1024, error) {
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(raw) != mlkem.SeedSize {
		return nil, ErrRefused
	}
	dk, err := mlkem.NewDecapsulationKey1024(raw)
	clear(raw)
	if err != nil {
		return nil, ErrRefused
	}
	return dk, nil
}

func privateFromText(text string) (*ecdh.PrivateKey, error) {
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(raw) != x25519Size {
		return nil, ErrRefused
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, ErrRefused
	}
	return priv, nil
}
