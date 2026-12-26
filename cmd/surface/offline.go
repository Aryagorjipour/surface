package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/Aryagorjipour/surface/pkg/mailboxclient"
	"github.com/Aryagorjipour/surface/pkg/session"
)

const (
	prekeyDirName   = "surface-prekeys"
	prekeyFileName  = "store.json"
	prekeyOPKTarget = 20
	prekeyOPKFloor  = 5
)

var (
	errOfflineMailbox = errors.New("mailbox is off")
	errOfflineBundle  = errors.New("peer prekey bundle identity mismatch")
)

type offlineSession struct {
	peer    string
	ratchet *session.Ratchet
}

type prekeyFile struct {
	Snapshot session.PreKeySnapshot `json:"snapshot"`
}

func (a *app) prekeysRootDir() string {
	if a != nil && a.prekeyRoot != "" {
		return a.prekeyRoot
	}
	return "."
}

func prekeysPath(root, myKey string) (string, error) {
	if myKey == "" || myKey != filepath.Base(myKey) {
		return "", errors.New("prekeys")
	}
	if root == "" {
		root = "."
	}
	return filepath.Join(root, prekeyDirName, myKey, prekeyFileName), nil
}

func (a *app) ensurePreKeys() error {
	if a == nil {
		return errSafetyIdentity
	}
	if err := a.ensureIdentity(); err != nil {
		return err
	}
	if a.sessionID == nil {
		return errSafetyIdentity
	}
	a.mu.Lock()
	ready := a.prekeys != nil
	a.mu.Unlock()
	if ready {
		return nil
	}
	store, err := a.loadPreKeyStore()
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.prekeys == nil {
		a.prekeys = store
	}
	a.mu.Unlock()
	return nil
}

func (a *app) loadPreKeyStore() (*session.PreKeyStore, error) {
	path, err := prekeysPath(a.prekeysRootDir(), a.myKey)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		var file prekeyFile
		if jsonErr := json.Unmarshal(raw, &file); jsonErr != nil {
			return nil, jsonErr
		}
		return session.RestorePreKeyStore(a.sessionID, file.Snapshot)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	store, err := session.NewPreKeyStore(a.sessionID)
	if err != nil {
		return nil, err
	}
	if _, err := store.RotateSignedPreKey(); err != nil {
		return nil, err
	}
	if err := store.GenerateOneTimePreKeys(prekeyOPKTarget); err != nil {
		return nil, err
	}
	if err := a.savePreKeyStore(store); err != nil {
		return nil, err
	}
	return store, nil
}

func (a *app) savePreKeyStore(store *session.PreKeyStore) error {
	if store == nil {
		return errSafetyIdentity
	}
	path, err := prekeysPath(a.prekeysRootDir(), a.myKey)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	snap, err := store.Snapshot()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(prekeyFile{Snapshot: snap})
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o600)
}

func (a *app) publishLocalPreKeys() error {
	if err := a.ensurePreKeys(); err != nil {
		return err
	}
	a.mu.Lock()
	store := a.prekeys
	a.mu.Unlock()
	if store == nil {
		return errSafetyIdentity
	}
	if len(store.UnusedOneTimePreKeys()) < prekeyOPKFloor {
		if err := store.GenerateOneTimePreKeys(prekeyOPKTarget); err != nil {
			return err
		}
	}
	bundle, opks, err := store.PublishMaterial()
	if err != nil {
		return err
	}
	if len(opks) > 100 {
		opks = opks[:100]
	}
	c, err := a.connector()
	if err != nil {
		return err
	}
	if err := c.PublishPreKeyBundle(a.requestCtx(), bundle, opks); err != nil {
		return err
	}
	return a.savePreKeyStore(store)
}

func (a *app) startOffline(ref, text string) error {
	if a.mailboxBox() == nil {
		return errOfflineMailbox
	}
	if err := a.ensurePreKeys(); err != nil {
		return err
	}
	key := a.resolvePeer(ref)
	if !session.ValidPublic(key) {
		return errBadPeerKey
	}
	c, err := a.connector()
	if err != nil {
		return err
	}
	bundle, err := c.FetchPreKeyBundle(a.requestCtx(), key)
	if err != nil {
		return err
	}
	presented := sessionPublicText(bundle.IdentityKey)
	if presented != key {
		return errOfflineBundle
	}
	if err := a.checkPeerPin(ref, presented); err != nil {
		return err
	}
	if a.sessionID == nil {
		return errSafetyIdentity
	}
	initial, ratchet, err := session.InitiateX3DH(a.sessionID, bundle, session.X3DHOptions{FirstPlaintext: []byte(text)})
	if err != nil {
		return err
	}
	raw, err := session.EncodeInitial(initial)
	if err != nil {
		return err
	}
	line, err := mailboxclient.EncodeSessionLine(raw)
	if err != nil {
		return err
	}
	a.syncBoxSession()
	if _, err := a.mailboxBox().Leave(a.requestCtx(), ref, line); err != nil {
		return err
	}
	a.offlineMu.Lock()
	if a.offline == nil {
		a.offline = map[string]*offlineSession{}
	}
	a.offline[key] = &offlineSession{peer: key, ratchet: ratchet}
	a.offlineMu.Unlock()
	a.println("started", key)
	return nil
}

func (a *app) openOfflineEnvelopes(rows []mailboxclient.Delivered) {
	if a == nil || len(rows) == 0 {
		return
	}
	if err := a.ensurePreKeys(); err != nil {
		a.println("offline error:", err)
		return
	}
	type item struct {
		from string
		raw  []byte
		kind byte
	}
	items := make([]item, 0, len(rows))
	for _, row := range rows {
		raw, ok, err := mailboxclient.DecodeSessionLine(row.Text)
		if err != nil || !ok {
			continue
		}
		kind, err := session.EnvelopeKind(raw)
		if err != nil {
			continue
		}
		items = append(items, item{from: row.From.String(), raw: raw, kind: kind})
	}
	for _, it := range items {
		if it.kind != session.EnvelopeInitial {
			continue
		}
		a.openOfflineInitial(it.from, it.raw)
	}
	progress := true
	for progress {
		progress = false
		for _, it := range items {
			if it.kind != session.EnvelopeRatchet {
				continue
			}
			if a.openOfflineRatchet(it.from, it.raw) {
				progress = true
			}
		}
	}
	a.mu.Lock()
	store := a.prekeys
	a.mu.Unlock()
	if store != nil {
		_ = a.savePreKeyStore(store)
	}
}

func (a *app) openOfflineInitial(from string, raw []byte) {
	msg, err := session.DecodeInitial(raw)
	if err != nil {
		return
	}
	presented := sessionPublicText(msg.IdentityKey)
	if presented == "" {
		return
	}
	if err := a.checkPeerPin(from, presented); err != nil {
		return
	}
	a.mu.Lock()
	store := a.prekeys
	a.mu.Unlock()
	plain, ratchet, err := session.RespondX3DH(store, msg, session.X3DHOptions{})
	if err != nil {
		a.println("offline error:", err)
		return
	}
	a.offlineMu.Lock()
	if a.offline == nil {
		a.offline = map[string]*offlineSession{}
	}
	a.offline[presented] = &offlineSession{peer: presented, ratchet: ratchet}
	a.offlineMu.Unlock()
	a.say("offline:", from, string(plain))
}

func (a *app) openOfflineRatchet(from string, raw []byte) bool {
	msg, err := session.DecodeRatchet(raw)
	if err != nil {
		return false
	}
	key := a.resolvePeer(from)
	a.offlineMu.Lock()
	sess := a.offline[key]
	if sess == nil {
		sess = a.offline[from]
	}
	a.offlineMu.Unlock()
	if sess == nil || sess.ratchet == nil {
		return false
	}
	plain, err := sess.ratchet.Decrypt(msg)
	if err != nil {
		return false
	}
	a.say("offline:", from, string(plain))
	return true
}

func sessionPublicText(raw []byte) string {
	if len(raw) != 32 {
		return ""
	}
	text := base64.RawURLEncoding.EncodeToString(raw)
	if !session.ValidPublic(text) {
		return ""
	}
	return text
}
