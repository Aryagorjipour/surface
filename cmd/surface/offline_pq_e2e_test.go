package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/internal/connector"
	"github.com/Aryagorjipour/surface/internal/hostport"
	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/Aryagorjipour/surface/pkg/mailboxclient"
	"github.com/Aryagorjipour/surface/pkg/session"
	_ "modernc.org/sqlite"
)

func TestOfflineHoldByIdentityKeyStartByIdentityKey(t *testing.T) {
	base := startMailboxConnector(t)
	root := t.TempDir()
	t.Chdir(root)

	alice := testMailboxApp(t, "alice", base, root)
	bob := testMailboxApp(t, "bob", base, root)
	if err := alice.mailboxBox().Hold(bob.peerKey(), bob.mailboxBox().Public().String()); err != nil {
		t.Fatal(err)
	}
	if err := bob.mailboxBox().Hold(alice.peerKey(), alice.mailboxBox().Public().String()); err != nil {
		t.Fatal(err)
	}
	if err := bob.publishLocalPreKeys(); err != nil {
		t.Fatal(err)
	}
	if err := alice.startOffline(bob.peerKey(), "hello-identity-hold"); err != nil {
		t.Fatal(err)
	}

	bob.collect()
	out := bob.out.(*lockedBuffer).String()
	if !strings.Contains(out, "hello-identity-hold") {
		t.Fatalf("bob output %q", out)
	}
}

func TestCollectUnopenableDropShowsError(t *testing.T) {
	base, dbPath := startMailboxConnectorDB(t)
	root := t.TempDir()
	t.Chdir(root)

	alice := testMailboxApp(t, "alice", base, root)
	bob := testMailboxApp(t, "bob", base, root)
	bindAndHold(t, alice, bob)
	if err := bob.publishLocalPreKeys(); err != nil {
		t.Fatal(err)
	}
	if err := alice.startOffline("bob", "keep-this-drop"); err != nil {
		t.Fatal(err)
	}

	id, body := onlyMailboxRow(t, dbPath)
	body[len(body)-1] ^= 0xff
	rewriteMailboxBody(t, dbPath, id, body)

	printed := captureStdout(t, bob.collect)
	shown := bob.out.(*lockedBuffer).String()
	if strings.Contains(shown, "keep-this-drop") || strings.Contains(printed, "keep-this-drop") {
		t.Fatalf("tampered drop was shown out %q stdout %q", shown, printed)
	}
	if !strings.Contains(printed, "collect refused") || !strings.Contains(printed, "unauth") {
		t.Fatalf("missing visible error %q", printed)
	}
	if n := mailboxRowCount(t, dbPath); n != 1 {
		t.Fatalf("unopenable drop deleted, rows %d", n)
	}
}

func TestHybridPQXDHOfflineMailboxRoundTrip(t *testing.T) {
	base := startMailboxConnector(t)
	root := t.TempDir()
	t.Chdir(root)

	alice := testMailboxApp(t, "alice", base, root)
	bob := testMailboxApp(t, "bob", base, root)
	bindAndHold(t, alice, bob)
	if err := bob.publishLocalPreKeys(); err != nil {
		t.Fatal(err)
	}

	fetched, err := alice.connectorClient(t).FetchPreKeyBundle(alice.requestCtx(), bob.peerKey())
	if err != nil {
		t.Fatal(err)
	}
	if !fetched.HasPQPreKey() {
		t.Fatal("published bundle missing ML-KEM-1024 prekey")
	}
	if err := alice.startOffline("bob", "hello-pq"); err != nil {
		t.Fatal(err)
	}

	bob.collect()
	out := bob.out.(*lockedBuffer).String()
	if !strings.Contains(out, "hello-pq") {
		t.Fatalf("bob output %q", out)
	}

	alice.offlineMu.Lock()
	sess := alice.offline[bob.peerKey()]
	alice.offlineMu.Unlock()
	if sess == nil || sess.ratchet == nil {
		t.Fatal("alice missing offline ratchet")
	}
	follow, err := sess.ratchet.Encrypt([]byte("follow-pq"))
	if err != nil {
		t.Fatal(err)
	}
	rawFollow, err := session.EncodeRatchet(follow)
	if err != nil {
		t.Fatal(err)
	}
	line, err := mailboxclient.EncodeSessionLine(rawFollow)
	if err != nil {
		t.Fatal(err)
	}
	line, err = alice.sealOfflineMailbox("bob", fetched, line)
	if err != nil {
		t.Fatal(err)
	}
	alice.syncBoxSession()
	if _, err := alice.mailboxBox().Leave(alice.requestCtx(), "bob", line); err != nil {
		t.Fatal(err)
	}

	restarted := restartMailboxApp(t, bob, base)
	restarted.collect()
	restartOut := restarted.out.(*lockedBuffer).String()
	if !strings.Contains(restartOut, "follow-pq") {
		t.Fatalf("restart follow-up %q", restartOut)
	}
}

func TestClassicBundleRejectedUnlessFallbackEnabled(t *testing.T) {
	base := startMailboxConnector(t)
	root := t.TempDir()
	t.Chdir(root)

	alice := testMailboxApp(t, "alice", base, root)
	bob := testMailboxApp(t, "bob", base, root)
	bindAndHold(t, alice, bob)

	classic, err := session.NewPreKeyStore(bob.sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := classic.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if err := classic.GenerateOneTimePreKeys(2); err != nil {
		t.Fatal(err)
	}
	bob.prekeys = classic
	if err := bob.savePreKeyStore(classic); err != nil {
		t.Fatal(err)
	}
	bundle, opks, err := classic.PublishMaterial()
	if err != nil {
		t.Fatal(err)
	}
	if bundle.HasPQPreKey() {
		t.Fatal("classic publish included a PQ prekey")
	}
	if _, err := bob.connectorClient(t).PublishPreKeyBundle(bob.requestCtx(), bundle, opks); err != nil {
		t.Fatal(err)
	}

	if err := alice.startOffline("bob", "classic"); !errors.Is(err, errOfflinePQ) {
		t.Fatalf("strict start err %v", err)
	}

	alice.allowClassic = true
	warned := captureStdout(t, func() {
		if err := alice.startOffline("bob", "classic-ok"); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(warned, session.ClassicFallbackWarning) {
		t.Fatalf("missing downgrade warning %q", warned)
	}

	bob.allowClassic = true
	bobWarned := captureStdout(t, func() {
		bob.collect()
	})
	if !strings.Contains(bobWarned, session.ClassicInboundFallbackWarning) {
		t.Fatalf("missing responder warning %q", bobWarned)
	}
	out := bob.out.(*lockedBuffer).String()
	if !strings.Contains(out, "classic-ok") {
		t.Fatalf("fallback output %q", out)
	}
}

func TestTamperedPQCiphertextLeavesOPKAndPins(t *testing.T) {
	base := startMailboxConnector(t)
	root := t.TempDir()
	t.Chdir(root)

	alice := testMailboxApp(t, "alice", base, root)
	bob := testMailboxApp(t, "bob", base, root)
	bindAndHold(t, alice, bob)
	if err := bob.publishLocalPreKeys(); err != nil {
		t.Fatal(err)
	}
	before := unusedOPKIDs(t, bob)
	pinsBefore := snapshotPins(t, bob)

	fetched, err := alice.connectorClient(t).FetchPreKeyBundle(alice.requestCtx(), bob.peerKey())
	if err != nil {
		t.Fatal(err)
	}
	initial, _, _, err := session.InitiatePQXDH(alice.sessionID, fetched, session.X3DHOptions{FirstPlaintext: []byte("tamper")})
	if err != nil {
		t.Fatal(err)
	}
	if len(initial.PQCiphertext) == 0 {
		t.Fatal("missing pq ciphertext")
	}
	initial.PQCiphertext[0] ^= 0x01
	raw, err := session.EncodeInitial(initial)
	if err != nil {
		t.Fatal(err)
	}
	line, err := mailboxclient.EncodeSessionLine(raw)
	if err != nil {
		t.Fatal(err)
	}
	line, err = alice.sealOfflineMailbox("bob", fetched, line)
	if err != nil {
		t.Fatal(err)
	}
	alice.syncBoxSession()
	if _, err := alice.mailboxBox().Leave(alice.requestCtx(), "bob", line); err != nil {
		t.Fatal(err)
	}

	bob.collect()
	if pinsAfter := snapshotPins(t, bob); pinsAfter != pinsBefore {
		t.Fatalf("tampered pq ciphertext mutated pins\nbefore %s\nafter %s", pinsBefore, pinsAfter)
	}
	if got := bob.resolvePeer("alice"); got != alice.peerKey() {
		t.Fatalf("tampered pq ciphertext changed alice pin to %s", got)
	}
	after := unusedOPKIDs(t, bob)
	if len(after) != len(before) {
		t.Fatalf("opk count before %d after %d", len(before), len(after))
	}
}

func TestLegacyS09StoreGainsPQPreKey(t *testing.T) {
	id, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	store, err := session.NewPreKeyStore(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if err := store.GenerateOneTimePreKeys(2); err != nil {
		t.Fatal(err)
	}
	snap, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	a := &app{
		myKey:      "legacy",
		identity:   id.PrivateKey(),
		sessionID:  id,
		pinsRoot:   root,
		prekeyRoot: root,
		offline:    map[string]*offlineSession{},
		out:        &lockedBuffer{},
	}
	if err := a.bindLabel("peer", sessionPublicText(id.PublicKey())); err != nil {
		t.Fatal(err)
	}
	path, err := prekeysPath(root, a.myKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(prekeyFile{Snapshot: snap})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := a.ensurePreKeys(); err != nil {
		t.Fatal(err)
	}
	if a.prekeys == nil || !a.prekeys.HasPQPreKey() {
		t.Fatal("legacy store did not gain a PQ prekey")
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file prekeyFile
	if err := json.Unmarshal(saved, &file); err != nil {
		t.Fatal(err)
	}
	if file.Snapshot.CurrentPQ == 0 || len(file.Snapshot.PQSigned) == 0 {
		t.Fatal("migrated store.json missing PQ fields")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("store.json mode %o", info.Mode().Perm())
	}
	if got := a.resolvePeer("peer"); got != sessionPublicText(id.PublicKey()) {
		t.Fatalf("pin lost: %s", got)
	}
}

func startMailboxConnector(t *testing.T) string {
	t.Helper()
	base, _ := startMailboxConnectorDB(t)
	return base
}

func startMailboxConnectorDB(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pq.db")
	key := make([]byte, 32)
	for i := range key {
		key[i] = 'k'
	}
	store, err := connector.Open(context.Background(), "file:"+dbPath, "", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := connector.NewHandlers(store, nil, logger, nil)
	h.SetBearer("dev")
	cfg := connector.DefaultConfig()
	cfg.SourceAllowance = 100000
	cfg.KeyAllowance = 100000
	h.SetLimits(connector.NewLimits(cfg))
	mux := http.NewServeMux()
	h.Register(mux)
	ctx, cancel := context.WithCancel(context.Background())
	wait, err := h.MountMailbox(ctx, mux, time.Hour, time.Hour)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		srv.Close()
		cancel()
		if wait != nil {
			wait()
		}
	})
	return srv.URL, dbPath
}

func onlyMailboxRow(t *testing.T, dbPath string) (string, []byte) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var id string
	var body []byte
	if err := db.QueryRow(`SELECT id, body FROM mailbox`).Scan(&id, &body); err != nil {
		t.Fatal(err)
	}
	return id, body
}

func rewriteMailboxBody(t *testing.T, dbPath, id string, body []byte) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`UPDATE mailbox SET body = ? WHERE id = ?`, body, id); err != nil {
		t.Fatal(err)
	}
}

func mailboxRowCount(t *testing.T, dbPath string) int {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM mailbox`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func testMailboxApp(t *testing.T, name, base, root string) *app {
	t.Helper()
	id, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	store, err := session.NewPreKeyStore(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RotatePQPreKey(); err != nil {
		t.Fatal(err)
	}
	if err := store.GenerateOneTimePreKeys(4); err != nil {
		t.Fatal(err)
	}
	listen, err := hostport.Parse("127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	a := &app{
		base:       base,
		myKey:      name,
		listenAddr: listen,
		token:      "dev",
		ctx:        context.Background(),
		identity:   id.PrivateKey(),
		sessionID:  id,
		prekeys:    store,
		pinsRoot:   root,
		prekeyRoot: root,
		offline:    map[string]*offlineSession{},
		out:        &lockedBuffer{},
	}
	if err := a.savePreKeyStore(store); err != nil {
		t.Fatal(err)
	}
	if err := a.openBox(time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := a.register("available"); err != nil {
		t.Fatal(err)
	}
	a.syncBoxSession()
	return a
}

func restartMailboxApp(t *testing.T, src *app, base string) *app {
	t.Helper()
	listen, err := hostport.Parse("127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	a := &app{
		base:       base,
		myKey:      src.myKey,
		listenAddr: listen,
		token:      "dev",
		ctx:        context.Background(),
		identity:   src.identity,
		sessionID:  src.sessionID,
		pinsRoot:   src.pinsRoot,
		prekeyRoot: src.prekeyRoot,
		offline:    map[string]*offlineSession{},
		out:        &lockedBuffer{},
	}
	if err := a.ensurePreKeys(); err != nil {
		t.Fatal(err)
	}
	if err := a.loadPins(); err != nil {
		t.Fatal(err)
	}
	if err := a.openBox(time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := a.register("available"); err != nil {
		t.Fatal(err)
	}
	a.syncBoxSession()
	return a
}

func bindAndHold(t *testing.T, alice, bob *app) {
	t.Helper()
	if err := alice.bindLabel("bob", bob.peerKey()); err != nil {
		t.Fatal(err)
	}
	if err := bob.bindLabel("alice", alice.peerKey()); err != nil {
		t.Fatal(err)
	}
	if err := alice.mailboxBox().Hold("bob", bob.mailboxBox().Public().String()); err != nil {
		t.Fatal(err)
	}
	if err := bob.mailboxBox().Hold("alice", alice.mailboxBox().Public().String()); err != nil {
		t.Fatal(err)
	}
}

func snapshotPins(t *testing.T, a *app) string {
	t.Helper()
	path, err := pinsPath(a.pinsRoot, a.myKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func (a *app) connectorClient(t *testing.T) *connectorclient.Client {
	t.Helper()
	c, err := a.connector()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func unusedOPKIDs(t *testing.T, a *app) map[uint32]struct{} {
	t.Helper()
	if err := a.ensurePreKeys(); err != nil {
		t.Fatal(err)
	}
	out := map[uint32]struct{}{}
	for _, opk := range a.prekeys.UnusedOneTimePreKeys() {
		out[opk.ID] = struct{}{}
	}
	return out
}
