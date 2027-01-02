package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/Aryagorjipour/surface/internal/shared"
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
	errOfflinePQ      = errors.New("post-quantum prekey required")
	offlineHPKEAAD    = []byte("surface-offline-hpke-v1")
)

const (
	sessionModePQXDH       = "pqxdh"
	sessionModeClassicX3DH = "classic-x3dh"
)

type offlineSession struct {
	peer    string
	ratchet *session.Ratchet
	mode    string
}

type prekeyFile struct {
	Snapshot     session.PreKeySnapshot          `json:"snapshot"`
	Sessions     map[string]session.RatchetState `json:"sessions,omitempty"`
	SessionModes map[string]string               `json:"session_modes,omitempty"`
}

func sessionModeFromNeg(neg session.X3DHNegotiation) string {
	if neg.UsedPQ {
		return sessionModePQXDH
	}
	if neg.DowngradedToClassic {
		return sessionModeClassicX3DH
	}
	return ""
}

func validSessionMode(mode string) bool {
	return mode == sessionModePQXDH || mode == sessionModeClassicX3DH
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
		return a.ensureOfflineSessions()
	}
	store, sessions, migrated, err := a.loadPreKeyStore()
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.prekeys == nil {
		a.prekeys = store
	}
	a.mu.Unlock()
	a.installOfflineSessions(sessions)
	if migrated {
		return a.savePreKeyStore(store)
	}
	return nil
}

func (a *app) ensureOfflineSessions() error {
	a.offlineMu.Lock()
	ready := a.offlineLoaded
	a.offlineMu.Unlock()
	if ready {
		return nil
	}
	store, sessions, migrated, err := a.loadPreKeyStore()
	if err != nil {
		return err
	}
	a.installOfflineSessions(sessions)
	if migrated {
		return a.savePreKeyStore(store)
	}
	return nil
}

func (a *app) installOfflineSessions(sessions map[string]*offlineSession) {
	a.offlineMu.Lock()
	defer a.offlineMu.Unlock()
	if a.offlineLoaded {
		return
	}
	if a.offline == nil {
		a.offline = map[string]*offlineSession{}
	}
	for peer, sess := range sessions {
		if sess == nil {
			continue
		}
		if _, exists := a.offline[peer]; !exists {
			a.offline[peer] = sess
		}
	}
	a.offlineLoaded = true
}

func (a *app) loadPreKeyStore() (*session.PreKeyStore, map[string]*offlineSession, bool, error) {
	path, err := prekeysPath(a.prekeysRootDir(), a.myKey)
	if err != nil {
		return nil, nil, false, err
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		var file prekeyFile
		if jsonErr := json.Unmarshal(raw, &file); jsonErr != nil {
			return nil, nil, false, jsonErr
		}
		store, err := session.RestorePreKeyStore(a.sessionID, file.Snapshot)
		if err != nil {
			return nil, nil, false, err
		}
		migrated := !store.HasPQPreKey()
		if err := ensurePQPreKey(store); err != nil {
			return nil, nil, false, err
		}
		sessions := map[string]*offlineSession{}
		for peer, state := range file.Sessions {
			ratchet, err := session.RestoreRatchet(state)
			if err != nil {
				return nil, nil, false, err
			}
			mode := file.SessionModes[peer]
			if mode != "" && !validSessionMode(mode) {
				return nil, nil, false, errors.New("prekeys")
			}
			sessions[peer] = &offlineSession{peer: peer, ratchet: ratchet, mode: mode}
		}
		return store, sessions, migrated, nil
	}
	if !os.IsNotExist(err) {
		return nil, nil, false, err
	}
	store, err := session.NewPreKeyStore(a.sessionID)
	if err != nil {
		return nil, nil, false, err
	}
	if _, err := store.RotateSignedPreKey(); err != nil {
		return nil, nil, false, err
	}
	if err := ensurePQPreKey(store); err != nil {
		return nil, nil, false, err
	}
	if err := store.GenerateOneTimePreKeys(prekeyOPKTarget); err != nil {
		return nil, nil, false, err
	}
	if err := a.savePreKeyStore(store); err != nil {
		return nil, nil, false, err
	}
	return store, map[string]*offlineSession{}, false, nil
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
	file := prekeyFile{Snapshot: snap, Sessions: map[string]session.RatchetState{}, SessionModes: map[string]string{}}
	a.offlineMu.Lock()
	for peer, sess := range a.offline {
		if sess == nil || sess.ratchet == nil || !session.ValidPublic(peer) {
			continue
		}
		state, err := sess.ratchet.Snapshot()
		if err != nil {
			a.offlineMu.Unlock()
			return err
		}
		file.Sessions[peer] = state
		if validSessionMode(sess.mode) {
			file.SessionModes[peer] = sess.mode
		}
	}
	a.offlineMu.Unlock()
	if len(file.SessionModes) == 0 {
		file.SessionModes = nil
	}
	raw, err := json.Marshal(file)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeAtomic0600(path, raw)
}

func writeAtomic0600(path string, raw []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "store-*.json")
	if err != nil {
		return err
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
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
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
	if err := ensurePQPreKey(store); err != nil {
		return err
	}
	remaining, err := a.publishBundle(store)
	if err != nil {
		return err
	}
	if remaining < prekeyOPKFloor {
		need := prekeyOPKTarget - remaining
		if need < 1 {
			need = prekeyOPKTarget
		}
		if err := store.GenerateOneTimePreKeys(need); err != nil {
			return err
		}
		if _, err := a.publishBundle(store); err != nil {
			return err
		}
	}
	return a.savePreKeyStore(store)
}

func (a *app) publishBundle(store *session.PreKeyStore) (int, error) {
	bundle, opks, err := store.PublishMaterial()
	if err != nil {
		return 0, err
	}
	if len(opks) > 100 {
		opks = opks[len(opks)-100:]
	}
	c, err := a.connector()
	if err != nil {
		return 0, err
	}
	return c.PublishPreKeyBundle(a.requestCtx(), bundle, opks)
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
	if a.sendBlockedForPeer(key) {
		pending, _ := a.pendingForPeer(key)
		_ = a.refuseBlockedSend(blockedDisplayNames(deskSnapshot{labels: a.labels}, []pendingPin{pending}))
		return errKeyChanged
	}
	if a.sessionID == nil {
		return errSafetyIdentity
	}
	opts := session.X3DHOptions{
		FirstPlaintext:       []byte(text),
		AllowClassicFallback: a.allowClassicFallback(),
	}
	initial, ratchet, neg, err := session.InitiatePQXDH(a.sessionID, bundle, opts)
	if err != nil {
		if errors.Is(err, session.ErrPQRequired) {
			return errOfflinePQ
		}
		return err
	}
	if neg.DowngradedToClassic && neg.Warning != "" {
		a.warnLoud(neg.Warning)
	}
	raw, err := session.EncodeInitial(initial)
	if err != nil {
		return err
	}
	line, err := mailboxclient.EncodeSessionLine(raw)
	if err != nil {
		return err
	}
	line, err = a.sealOfflineMailbox(ref, bundle, line)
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
	a.offline[key] = &offlineSession{peer: key, ratchet: ratchet, mode: sessionModeFromNeg(neg)}
	a.offlineMu.Unlock()
	a.mu.Lock()
	store := a.prekeys
	a.mu.Unlock()
	if store != nil {
		if err := a.savePreKeyStore(store); err != nil {
			return err
		}
	}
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
		if err := a.savePreKeyStore(store); err != nil {
			a.println("offline error:", err)
			if a.logger != nil {
				a.logger.Warn("prekeys", "op", "save", "err", err)
			}
		}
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
	if err := a.inspectPeerPin(from, presented); err != nil {
		return
	}
	a.mu.Lock()
	store := a.prekeys
	a.mu.Unlock()
	plain, ratchet, neg, err := session.RespondPQXDH(store, msg, session.X3DHOptions{
		AllowClassicFallback: a.allowClassicFallback(),
	})
	if err != nil {
		if errors.Is(err, session.ErrPQRequired) {
			a.println("offline error:", errOfflinePQ)
			return
		}
		a.println("offline error:", err)
		return
	}
	if err := a.checkPeerPin(from, presented); err != nil {
		return
	}
	if neg.DowngradedToClassic && neg.Warning != "" {
		a.warnLoud(neg.Warning)
	}
	a.offlineMu.Lock()
	if a.offline == nil {
		a.offline = map[string]*offlineSession{}
	}
	a.offline[presented] = &offlineSession{peer: presented, ratchet: ratchet, mode: sessionModeFromNeg(neg)}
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

func ensurePQPreKey(store *session.PreKeyStore) error {
	if store == nil {
		return errSafetyIdentity
	}
	if store.HasPQPreKey() {
		return nil
	}
	_, err := store.RotatePQPreKey()
	return err
}

func classicFallbackEnabled(lookup func(string) (string, bool)) (bool, error) {
	if lookup == nil {
		return false, nil
	}
	raw, ok := lookup("SURFACE_ALLOW_CLASSIC_FALLBACK")
	if !ok {
		return false, nil
	}
	return shared.ParseBoolSetting("SURFACE_ALLOW_CLASSIC_FALLBACK", raw)
}

func (a *app) allowClassicFallback() bool {
	return a != nil && a.allowClassic
}

func (a *app) sealOfflineMailbox(ref string, bundle session.PreKeyBundle, line string) (string, error) {
	if !bundle.HasPQPreKey() {
		return line, nil
	}
	box := a.mailboxBox()
	if box == nil {
		return "", errOfflineMailbox
	}
	held, ok := box.HeldRecipient(ref)
	if !ok || held.PublicKey() == nil {
		return "", mailboxclient.ErrNoKey
	}
	blob, err := session.SealMailboxHybrid(session.MailboxHybridPublic{
		X25519: held.PublicKey().Bytes(),
		MLKEM:  bundle.PQPreKey,
	}, []byte(line), offlineHPKEAAD)
	if err != nil {
		return "", err
	}
	return mailboxclient.EncodeHybridMailboxLine(blob)
}

func (a *app) openMailboxPayload(text string) (string, bool, error) {
	blob, hybrid, err := mailboxclient.DecodeHybridMailboxLine(text)
	if err != nil || !hybrid {
		return text, hybrid, err
	}
	plain, err := a.openOfflineHybrid(blob)
	if err != nil {
		return "", true, err
	}
	return string(plain), true, nil
}

func (a *app) openOfflineHybrid(blob []byte) ([]byte, error) {
	box := a.mailboxBox()
	if box == nil || box.PrivateKey() == nil {
		return nil, errOfflineMailbox
	}
	if err := a.ensurePreKeys(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	store := a.prekeys
	a.mu.Unlock()
	if store == nil {
		return nil, errSafetyIdentity
	}
	for _, dk := range store.PQDecapsulationKeys() {
		priv, err := session.MailboxHybridPrivateFromKeys(box.PrivateKey(), dk)
		if err != nil {
			continue
		}
		plain, err := session.OpenMailboxHybrid(priv, blob, offlineHPKEAAD)
		if err == nil {
			return plain, nil
		}
	}
	return nil, session.ErrRefused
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
