package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/Aryagorjipour/surface/pkg/session"
)

const (
	pinsDirName  = "surface-peers"
	pinsFileName = "pins.json"
	pinsVersion  = 1
	labelMax     = 64
)

var (
	errKeyChanged  = errors.New("peer identity key changed")
	errNoPending   = errors.New("no pending identity key change")
	errBadLabel    = errors.New("label must be a local name, not a public key")
	errBadPeerKey  = errors.New("peer key is not a canonical public key")
	errPinsPersist = errors.New("peer pins were not saved")
	errPinsFile    = errors.New("peer pins file is invalid")
	renamePins     = os.Rename
)

type verifiedPin struct {
	SafetyNumber string `json:"safety_number"`
	VerifiedAt   string `json:"verified_at"`
}

type pinDocument struct {
	Version   int                      `json:"version"`
	Keys      []string                 `json:"keys"`
	Labels    map[string]string        `json:"labels"`
	Redirects map[string]string        `json:"redirects,omitempty"`
	Verified  map[string]verifiedPin   `json:"verified,omitempty"`
	Pending   map[string]pendingPinDoc `json:"pending,omitempty"`
	KnownV3   []string                 `json:"known_v3,omitempty"`
}

type pendingPinDoc struct {
	OldKey string `json:"old_key"`
	NewKey string `json:"new_key"`
}

type pendingPin struct {
	ref      string
	oldKey   string
	newKey   string
	oldPrint string
	newPrint string
}

func pendingAppliesTo(p pendingPin, peerKey string) bool {
	return peerKey != "" && (p.oldKey == peerKey || p.ref == peerKey)
}

func fingerprintOf(publicText string) (string, error) {
	pub, err := session.ParsePublic(publicText)
	if err != nil {
		return "", errBadPeerKey
	}
	sum := sha256.Sum256(pub.Bytes())
	hexed := strings.ToUpper(hex.EncodeToString(sum[:16]))
	parts := make([]string, 0, 8)
	for i := 0; i < len(hexed); i += 4 {
		parts = append(parts, hexed[i:i+4])
	}
	return strings.Join(parts, " "), nil
}

func validLabel(label string) bool {
	if label == "" || len(label) > labelMax || session.ValidPublic(label) {
		return false
	}
	if label != filepath.Base(label) || strings.ContainsAny(label, " \t\n") {
		return false
	}
	return true
}

func pinsPath(root, myKey string) (string, error) {
	if myKey == "" || myKey != filepath.Base(myKey) {
		return "", errors.New("peer pins")
	}
	if root == "" {
		root = "."
	}
	return filepath.Join(root, pinsDirName, myKey, pinsFileName), nil
}

func (a *app) pinsRootDir() string {
	if a != nil && a.pinsRoot != "" {
		return a.pinsRoot
	}
	return "."
}

func (a *app) ensurePins() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	loaded := a.pinsLoaded
	a.mu.Unlock()
	if loaded {
		return nil
	}
	return a.loadPins()
}

func (a *app) loadPins() error {
	if a == nil {
		return nil
	}
	path, err := pinsPath(a.pinsRootDir(), a.myKey)
	keys := map[string]struct{}{}
	labels := map[string]string{}
	redirects := map[string]string{}
	verified := map[string]verifiedPin{}
	pending := map[string]pendingPin{}
	knownV3 := map[string]struct{}{}
	if err == nil {
		raw, readErr := os.ReadFile(path)
		if readErr == nil {
			var doc pinDocument
			if jsonErr := json.Unmarshal(raw, &doc); jsonErr != nil {
				return errPinsFile
			}
			if doc.Version != pinsVersion {
				return errPinsFile
			}
			for _, key := range doc.Keys {
				if !session.ValidPublic(key) {
					return errPinsFile
				}
				keys[key] = struct{}{}
			}
			for label, key := range doc.Labels {
				if !validLabel(label) || !session.ValidPublic(key) {
					return errPinsFile
				}
				labels[label] = key
				keys[key] = struct{}{}
			}
			for from, to := range doc.Redirects {
				if !session.ValidPublic(from) || !session.ValidPublic(to) {
					return errPinsFile
				}
				redirects[from] = to
				keys[to] = struct{}{}
			}
			for key, row := range doc.Verified {
				if !session.ValidPublic(key) || strings.TrimSpace(row.SafetyNumber) == "" || strings.TrimSpace(row.VerifiedAt) == "" {
					return errPinsFile
				}
				verified[key] = row
				keys[key] = struct{}{}
			}
			for ref, row := range doc.Pending {
				loaded, loadErr := pendingFromDoc(ref, row)
				if loadErr != nil {
					return loadErr
				}
				pending[ref] = loaded
			}
			for _, key := range doc.KnownV3 {
				if !session.ValidPublic(key) {
					return errPinsFile
				}
				knownV3[key] = struct{}{}
			}
		} else if !os.IsNotExist(readErr) {
			return readErr
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pinsLoaded {
		return nil
	}
	a.pinnedKeys = keys
	a.pinRedirects = redirects
	a.verifiedPins = verified
	a.pendingPins = pending
	a.knownV3 = knownV3
	if a.labels == nil {
		a.labels = labels
	} else {
		for label, key := range labels {
			if _, exists := a.labels[label]; !exists {
				a.labels[label] = key
			}
		}
	}
	a.pinsLoaded = true
	return nil
}

func pendingFromDoc(ref string, row pendingPinDoc) (pendingPin, error) {
	if ref == "" || (!validLabel(ref) && !session.ValidPublic(ref)) {
		return pendingPin{}, errPinsFile
	}
	if !session.ValidPublic(row.OldKey) || !session.ValidPublic(row.NewKey) || row.OldKey == row.NewKey {
		return pendingPin{}, errPinsFile
	}
	oldPrint, err := fingerprintOf(row.OldKey)
	if err != nil {
		oldPrint = row.OldKey
	}
	newPrint, err := fingerprintOf(row.NewKey)
	if err != nil {
		newPrint = row.NewKey
	}
	return pendingPin{ref: ref, oldKey: row.OldKey, newKey: row.NewKey, oldPrint: oldPrint, newPrint: newPrint}, nil
}

func (a *app) savePinsLocked() error {
	path, err := pinsPath(a.pinsRootDir(), a.myKey)
	if err != nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return errPinsPersist
	}
	doc := pinDocument{Version: pinsVersion, Labels: map[string]string{}, Redirects: map[string]string{}, Verified: map[string]verifiedPin{}, Pending: map[string]pendingPinDoc{}}
	for key := range a.knownV3 {
		if session.ValidPublic(key) {
			doc.KnownV3 = append(doc.KnownV3, key)
		}
	}
	sort.Strings(doc.KnownV3)
	for key := range a.pinnedKeys {
		doc.Keys = append(doc.Keys, key)
	}
	sort.Strings(doc.Keys)
	for label, key := range a.labels {
		if validLabel(label) && session.ValidPublic(key) {
			doc.Labels[label] = key
		}
	}
	for from, to := range a.pinRedirects {
		if session.ValidPublic(from) && session.ValidPublic(to) {
			doc.Redirects[from] = to
		}
	}
	for key, row := range a.verifiedPins {
		if session.ValidPublic(key) && strings.TrimSpace(row.SafetyNumber) != "" && strings.TrimSpace(row.VerifiedAt) != "" {
			doc.Verified[key] = row
		}
	}
	for ref, pending := range a.pendingPins {
		if ref == "" || (!validLabel(ref) && !session.ValidPublic(ref)) {
			continue
		}
		if !session.ValidPublic(pending.oldKey) || !session.ValidPublic(pending.newKey) {
			continue
		}
		doc.Pending[ref] = pendingPinDoc{OldKey: pending.oldKey, NewKey: pending.newKey}
	}
	if len(doc.Pending) == 0 {
		doc.Pending = nil
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return errPinsPersist
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), "pins-*.json")
	if err != nil {
		return errPinsPersist
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return errPinsPersist
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return errPinsPersist
	}
	if err := tmp.Close(); err != nil {
		return errPinsPersist
	}
	if err := renamePins(tmpName, path); err != nil {
		return errPinsPersist
	}
	ok = true
	return nil
}

func presentedKey(p *peer) string {
	if p == nil {
		return ""
	}
	if p.Identity != "" {
		return p.Identity
	}
	return p.Key
}

func (a *app) inspectPeerPin(ref, presented string) error {
	if a == nil || !session.ValidPublic(presented) {
		return nil
	}
	if err := a.ensurePins(); err != nil {
		return err
	}
	warning, err := a.inspectPeerPinLocked(ref, presented)
	if warning != "" {
		a.warnLoud(warning)
	}
	return err
}

func (a *app) inspectPeerPinLocked(ref, presented string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	pinned := ""
	if session.ValidPublic(ref) {
		if redirected := a.pinRedirects[ref]; redirected != "" {
			pinned = redirected
		} else if _, ok := a.pinnedKeys[ref]; ok {
			pinned = ref
		}
		expect := ref
		if pinned != "" {
			expect = pinned
		}
		if presented != expect {
			if pinned == "" {
				pinned = ref
			}
			return readOnlyKeyChangeWarning(ref, pinned, presented), errKeyChanged
		}
		return "", nil
	}
	if key := a.labels[ref]; key != "" {
		pinned = key
	}
	if pinned != "" && pinned != presented {
		return readOnlyKeyChangeWarning(ref, pinned, presented), errKeyChanged
	}
	return "", nil
}

func readOnlyKeyChangeWarning(ref, oldKey, newKey string) string {
	oldPrint, err := fingerprintOf(oldKey)
	if err != nil {
		oldPrint = oldKey
	}
	newPrint, err := fingerprintOf(newKey)
	if err != nil {
		newPrint = newKey
	}
	return keyChangeWarning(ref, oldPrint, newPrint, "")
}

func (a *app) checkPeerPin(ref, presented string) error {
	return a.checkPeerPinID(ref, presented, "")
}

func (a *app) checkPeerPinID(ref, presented, requestID string) error {
	warning, err := a.observePeerPin(ref, presented, requestID)
	if warning != "" {
		a.warnLoud(warning)
	}
	return err
}

func pinRef(ref string) string {
	if remote, err := connectorclient.ParseRemoteAddr(ref); err == nil {
		return remote.PubKey
	}
	return ref
}

func (a *app) observePeerPin(ref, presented, requestID string) (string, error) {
	ref = pinRef(ref)
	if a == nil || !session.ValidPublic(presented) {
		return "", nil
	}
	if err := a.ensurePins(); err != nil {
		return "", err
	}
	warning, err := a.checkPeerPinLocked(ref, presented, requestID)
	if errors.Is(err, errKeyChanged) {
		a.dropQueuedSendsForPending()
	}
	return warning, err
}

func (a *app) checkPeerPinLocked(ref, presented, requestID string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pinnedKeys == nil {
		a.pinnedKeys = map[string]struct{}{}
	}
	if a.labels == nil {
		a.labels = map[string]string{}
	}
	if a.pinRedirects == nil {
		a.pinRedirects = map[string]string{}
	}
	if a.verifiedPins == nil {
		a.verifiedPins = map[string]verifiedPin{}
	}
	pinned := ""
	if session.ValidPublic(ref) {
		if redirected := a.pinRedirects[ref]; redirected != "" {
			pinned = redirected
		} else if _, ok := a.pinnedKeys[ref]; ok {
			pinned = ref
		}
		expect := ref
		if pinned != "" {
			expect = pinned
		}
		if presented != expect {
			if pinned == "" {
				pinned = ref
			}
			return a.stageKeyChangeLocked(ref, pinned, presented, requestID)
		}
	} else if key := a.labels[ref]; key != "" {
		pinned = key
	}
	if pinned != "" && pinned != presented {
		return a.stageKeyChangeLocked(ref, pinned, presented, requestID)
	}
	return "", a.recordPinLocked(ref, presented)
}

func (a *app) recordPinLocked(ref, key string) error {
	if a.pinnedKeys == nil {
		a.pinnedKeys = map[string]struct{}{}
	}
	if a.labels == nil {
		a.labels = map[string]string{}
	}
	_, known := a.pinnedKeys[key]
	labelChanged := false
	if validLabel(ref) && ref != a.myKey {
		if existing := a.labels[ref]; existing != "" && existing != key {
			return errKeyChanged
		}
		if a.labels[ref] != key {
			a.labels[ref] = key
			labelChanged = true
		}
	}
	a.pinnedKeys[key] = struct{}{}
	if known && !labelChanged {
		return nil
	}
	return a.savePinsLocked()
}

func (a *app) stageKeyChangeLocked(ref, oldKey, newKey, requestID string) (string, error) {
	oldPrint, err := fingerprintOf(oldKey)
	if err != nil {
		oldPrint = oldKey
	}
	newPrint, err := fingerprintOf(newKey)
	if err != nil {
		newPrint = newKey
	}
	if a.pendingPins == nil {
		a.pendingPins = map[string]pendingPin{}
	}
	a.pendingPins[ref] = pendingPin{ref: ref, oldKey: oldKey, newKey: newKey, oldPrint: oldPrint, newPrint: newPrint}
	a.clearVerifiedLocked(oldKey)
	warning := keyChangeWarning(ref, oldPrint, newPrint, requestID)
	if err := a.savePinsLocked(); err != nil {
		warning += "\n" + errPinsPersist.Error()
	}
	return warning, errKeyChanged
}

func (a *app) clearVerifiedLocked(key string) {
	if a == nil || a.verifiedPins == nil || key == "" {
		return
	}
	delete(a.verifiedPins, key)
}

func keyChangeWarning(ref, oldPrint, newPrint, requestID string) string {
	lines := []string{
		"WARNING: peer identity key changed for " + ref,
		"pinned fingerprint:",
		oldPrint,
		"presented fingerprint:",
		newPrint,
		"the pinned key was not updated",
		"safety number verification was cleared",
		"type trust " + ref + " to accept the new key",
	}
	if requestID != "" {
		lines = append(lines, "request id: "+requestID)
	}
	return strings.Join(lines, "\n")
}

func (a *app) warnLoud(text string) {
	if a != nil && a.deskCh != nil {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			a.note(note{kind: noteText, text: line})
		}
		return
	}
	fmt.Println(text)
}

func (a *app) acceptPin(ref string) error {
	if err := a.ensurePins(); err != nil {
		return err
	}
	a.mu.Lock()
	pending, ok := a.pendingPins[ref]
	if !ok {
		a.mu.Unlock()
		return errNoPending
	}
	if a.pinnedKeys == nil {
		a.pinnedKeys = map[string]struct{}{}
	}
	if a.labels == nil {
		a.labels = map[string]string{}
	}
	a.pinnedKeys[pending.newKey] = struct{}{}
	if validLabel(ref) {
		a.labels[ref] = pending.newKey
	} else if session.ValidPublic(ref) {
		if a.pinRedirects == nil {
			a.pinRedirects = map[string]string{}
		}
		a.pinRedirects[ref] = pending.newKey
	}
	a.clearVerifiedLocked(pending.oldKey)
	a.clearVerifiedLocked(pending.newKey)
	delete(a.pendingPins, ref)
	err := a.savePinsLocked()
	a.mu.Unlock()
	if err != nil {
		return err
	}
	a.resurfaceHeldInvites()
	return nil
}

func (a *app) bindLabel(label, key string) error {
	if !validLabel(label) {
		return errBadLabel
	}
	if !session.ValidPublic(key) {
		return errBadPeerKey
	}
	return a.checkPeerPin(label, key)
}

func (a *app) rememberLabel(label, key string) {
	if a == nil || label == "" || key == "" || label == key {
		return
	}
	if err := a.ensurePins(); err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.labels == nil {
		a.labels = make(map[string]string)
	}
	a.labels[label] = key
	_ = a.savePinsLocked()
}

func (a *app) resolvePeer(ref string) string {
	if a == nil {
		return ref
	}
	_ = a.ensurePins()
	a.mu.Lock()
	defer a.mu.Unlock()
	if remote, err := connectorclient.ParseRemoteAddr(ref); err == nil {
		ref = remote.PubKey
	}
	if session.ValidPublic(ref) {
		if redirected := a.pinRedirects[ref]; redirected != "" {
			return redirected
		}
		return ref
	}
	if a.labels != nil {
		if key, ok := a.labels[ref]; ok && key != "" {
			return key
		}
	}
	return ref
}

func (a *app) showFingerprint(ref string) {
	if a == nil {
		return
	}
	if ref == "" {
		if err := a.ensureIdentity(); err != nil {
			a.println("fingerprint error:", err)
			return
		}
		print, err := fingerprintOf(a.peerKey())
		if err != nil {
			a.println("fingerprint error:", err)
			return
		}
		a.println("fingerprint", print)
		return
	}
	key := a.resolvePeer(ref)
	if !session.ValidPublic(key) {
		a.println("fingerprint error:", errBadPeerKey)
		return
	}
	print, err := fingerprintOf(key)
	if err != nil {
		a.println("fingerprint error:", err)
		return
	}
	a.println("fingerprint", print)
}

func (a *app) peerKnownV3(peer string) bool {
	if a == nil || peer == "" {
		return false
	}
	if err := a.ensurePins(); err != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.knownV3[peer]
	return ok
}

func (a *app) recordPeerV3(peer string) {
	if a == nil || !session.ValidPublic(peer) {
		return
	}
	if err := a.ensurePins(); err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.knownV3 == nil {
		a.knownV3 = map[string]struct{}{}
	}
	if _, exists := a.knownV3[peer]; exists {
		return
	}
	a.knownV3[peer] = struct{}{}
	_ = a.savePinsLocked()
}
