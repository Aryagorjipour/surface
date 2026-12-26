package main

import (
	"errors"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
)

var (
	errSafetyPeer     = errors.New("peer key is not a canonical public key")
	errSafetyIdentity = errors.New("local identity is missing")
	errSafetyUnpinned = errors.New("peer is not pinned")
)

func (a *app) showSafety(ref string) {
	if a == nil {
		return
	}
	fp, key, verified, err := a.safetyFor(ref)
	if err != nil {
		a.println("safety error:", err)
		return
	}
	a.println("safety", key)
	a.println(fp.Display)
	a.println("qr", string(fp.QRPayload))
	if verified {
		a.println("verified yes")
		return
	}
	a.println("verified no")
}

func (a *app) safetyFor(ref string) (session.SafetyFingerprint, string, bool, error) {
	if err := a.ensureIdentity(); err != nil {
		return session.SafetyFingerprint{}, "", false, err
	}
	if a.identity == nil {
		return session.SafetyFingerprint{}, "", false, errSafetyIdentity
	}
	key := a.resolvePeer(ref)
	if !session.ValidPublic(key) {
		return session.SafetyFingerprint{}, "", false, errSafetyPeer
	}
	peer, err := session.ParsePublic(key)
	if err != nil {
		return session.SafetyFingerprint{}, "", false, errSafetyPeer
	}
	fp, err := session.SafetyNumber(a.identity.PublicKey().Bytes(), peer.Bytes())
	if err != nil {
		return session.SafetyFingerprint{}, "", false, err
	}
	return fp, key, a.safetyVerified(key, fp.Display), nil
}

func (a *app) safetyVerified(key, display string) bool {
	if err := a.ensurePins(); err != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	row, ok := a.verifiedPins[key]
	return ok && row.SafetyNumber == display
}

func (a *app) markSafetyVerified(ref string) error {
	fp, key, _, err := a.safetyFor(ref)
	if err != nil {
		return err
	}
	if err := a.ensurePins(); err != nil {
		return err
	}
	if err := a.checkPeerPin(ref, key); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.verifiedPins == nil {
		a.verifiedPins = map[string]verifiedPin{}
	}
	if _, pinned := a.pinnedKeys[key]; !pinned {
		return errSafetyUnpinned
	}
	a.verifiedPins[key] = verifiedPin{
		SafetyNumber: fp.Display,
		VerifiedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	return a.savePinsLocked()
}

func (a *app) clearSafetyVerified(ref string) error {
	key := a.resolvePeer(ref)
	if !session.ValidPublic(key) {
		return errSafetyPeer
	}
	if err := a.ensurePins(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.clearVerifiedLocked(key)
	return a.savePinsLocked()
}
