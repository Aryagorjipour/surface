package main

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Aryagorjipour/surface/internal/connector"
	"github.com/Aryagorjipour/surface/internal/relay"
	"github.com/Aryagorjipour/surface/pkg/session"
	_ "modernc.org/sqlite"
)

func TestChannelGroupE2E(t *testing.T) {
	base, dbPath := startChannelConnector(t)
	aliceDir, bobDir, carolDir, daveDir := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	aliceKey := channelPub(t, aliceDir, "alice")
	bobKey := channelPub(t, bobDir, "bob")
	carolKey := channelPub(t, carolDir, "carol")
	daveKey := channelPub(t, daveDir, "dave")
	_ = aliceKey

	mustChannel(t, aliceDir, base, "alice", "keypackage")
	mustChannel(t, bobDir, base, "bob", "keypackage")
	mustChannel(t, carolDir, base, "carol", "keypackage")
	mustChannel(t, daveDir, base, "dave", "keypackage")

	mustChannel(t, aliceDir, base, "alice", "create", "group", "crew", "Crew")
	mustChannel(t, aliceDir, base, "alice", "invite", "crew", bobKey)
	mustChannel(t, aliceDir, base, "alice", "invite", "crew", carolKey)
	mustChannel(t, bobDir, base, "bob", "sync", "crew")
	mustChannel(t, carolDir, base, "carol", "sync", "crew")

	mustChannel(t, aliceDir, base, "alice", "invite", "crew", daveKey)
	mustChannel(t, bobDir, base, "bob", "sync", "crew")
	mustChannel(t, carolDir, base, "carol", "sync", "crew")
	mustChannel(t, daveDir, base, "dave", "sync", "crew")

	mustChannel(t, daveDir, base, "dave", "send", "crew", "hello-from-dave")
	mustChannel(t, aliceDir, base, "alice", "send", "crew", "hello-from-alice")
	for _, client := range []struct{ dir, key string }{
		{aliceDir, "alice"}, {bobDir, "bob"}, {carolDir, "carol"}, {daveDir, "dave"},
	} {
		out := mustChannel(t, client.dir, base, client.key, "read", "crew")
		if !strings.Contains(out, "hello-from-dave") || !strings.Contains(out, "hello-from-alice") {
			t.Fatalf("%s read %q", client.key, out)
		}
	}

	info := mustChannel(t, aliceDir, base, "alice", "info", "crew")
	if !strings.Contains(info, bobKey) || !strings.Contains(info, "admin") {
		t.Fatalf("info %q", info)
	}

	mustChannel(t, aliceDir, base, "alice", "remove", "crew", bobKey)
	bobSync := channelOut(t, bobDir, base, "bob", "sync", "crew")
	if bobSync.err == nil {
		t.Fatal("removed member sync succeeded")
	}
	mustChannel(t, carolDir, base, "carol", "sync", "crew")
	mustChannel(t, daveDir, base, "dave", "sync", "crew")
	mustChannel(t, aliceDir, base, "alice", "send", "crew", "after-remove")

	bobRead := channelOut(t, bobDir, base, "bob", "read", "crew")
	if strings.Contains(bobRead.out, "after-remove") {
		t.Fatalf("removed member read %q err %v", bobRead.out, bobRead.err)
	}
	carolOut := mustChannel(t, carolDir, base, "carol", "read", "crew")
	if !strings.Contains(carolOut, "after-remove") {
		t.Fatalf("carol read %q", carolOut)
	}

	assertNoPlaintext(t, dbPath, "hello-from-dave", "hello-from-alice", "after-remove")
}

func TestChannelBroadcastE2E(t *testing.T) {
	base, dbPath := startChannelConnector(t)
	ownerDir, pubDir, subDir := t.TempDir(), t.TempDir(), t.TempDir()
	pubKey := channelPub(t, pubDir, "pub")
	subKey := channelPub(t, subDir, "sub")

	mustChannel(t, ownerDir, base, "owner", "keypackage")
	mustChannel(t, pubDir, base, "pub", "keypackage")
	mustChannel(t, subDir, base, "sub", "keypackage")
	mustChannel(t, ownerDir, base, "owner", "create", "broadcast", "news", "News")
	mustChannel(t, ownerDir, base, "owner", "invite", "news", pubKey)
	mustChannel(t, ownerDir, base, "owner", "invite", "news", subKey)
	mustChannel(t, pubDir, base, "pub", "sync", "news")
	mustChannel(t, subDir, base, "sub", "sync", "news")
	mustChannel(t, ownerDir, base, "owner", "promote", "news", pubKey)
	mustChannel(t, pubDir, base, "pub", "sync", "news")
	mustChannel(t, subDir, base, "sub", "sync", "news")

	mustChannel(t, pubDir, base, "pub", "send", "news", "publisher-ok")
	subOut := mustChannel(t, subDir, base, "sub", "read", "news")
	if !strings.Contains(subOut, "publisher-ok") {
		t.Fatalf("subscriber read %q", subOut)
	}

	subSend := channelOut(t, subDir, base, "sub", "send", "news", "subscriber-should-fail")
	if subSend.err == nil {
		t.Fatal("subscriber send succeeded")
	}

	mustChannel(t, ownerDir, base, "owner", "demote", "news", pubKey)
	mustChannel(t, pubDir, base, "pub", "sync", "news")
	mustChannel(t, subDir, base, "sub", "sync", "news")
	demoted := channelOut(t, pubDir, base, "pub", "send", "news", "after-demote")
	if demoted.err == nil {
		t.Fatal("demoted publisher send succeeded")
	}
	ownerRead := mustChannel(t, ownerDir, base, "owner", "read", "news")
	if strings.Contains(ownerRead, "after-demote") || strings.Contains(ownerRead, "subscriber-should-fail") {
		t.Fatalf("owner read %q", ownerRead)
	}

	assertNoPlaintext(t, dbPath, "publisher-ok", "subscriber-should-fail", "after-demote")
}

func TestChannelCLIRequiresVerb(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	err := run([]string{"channel"}, func(string) (string, bool) { return "", false }, logger, strings.NewReader(""))
	if err == nil {
		t.Fatal("expected usage error")
	}
}

type channelResult struct {
	out string
	err error
}

func startChannelConnector(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "channels.db")
	key := bytes.Repeat([]byte("k"), 32)
	store, err := connector.Open(context.Background(), "file:"+dbPath, "", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	h := connector.NewHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	cfg := connector.DefaultConfig()
	cfg.SourceAllowance = 100000
	cfg.KeyAllowance = 100000
	h.SetLimits(connector.NewLimits(cfg))
	h.SetChannels(connector.ChannelsConfig{Enabled: true, Policy: relay.PolicyOpen, Entitlements: relay.NewMemoryEntitlementStore()})
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, dbPath
}

func channelPub(t *testing.T, dir, name string) string {
	t.Helper()
	t.Chdir(dir)
	_, id, err := loadSessionIdentity(func(string) (string, bool) { return "", false }, name)
	if err != nil {
		t.Fatal(err)
	}
	return session.PublicText(id.PrivateKey().PublicKey())
}

func mustChannel(t *testing.T, dir, base, key string, args ...string) string {
	t.Helper()
	got := channelOut(t, dir, base, key, args...)
	if got.err != nil {
		t.Fatalf("%s %v: %v\n%s", key, args, got.err, got.out)
	}
	return got.out
}

func channelOut(t *testing.T, dir, base, key string, args ...string) channelResult {
	t.Helper()
	t.Chdir(dir)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	cmd := append([]string{"channel", base, key}, args...)
	runErr := run(cmd, func(string) (string, bool) { return "", false }, slog.New(slog.NewTextHandler(io.Discard, nil)), strings.NewReader(""))
	_ = w.Close()
	os.Stdout = old
	raw, _ := io.ReadAll(r)
	_ = r.Close()
	return channelResult{out: string(raw), err: runErr}
}

func assertNoPlaintext(t *testing.T, dbPath string, secrets ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	tables := []string{"ds_key_packages", "ds_channels", "ds_handshake", "ds_messages"}
	var dump []byte
	for _, table := range tables {
		rows, err := db.Query("SELECT * FROM " + table)
		if err != nil {
			t.Fatal(err)
		}
		cols, err := rows.Columns()
		if err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
			for _, v := range vals {
				switch x := v.(type) {
				case []byte:
					dump = append(dump, x...)
				case string:
					dump = append(dump, x...)
				}
			}
		}
		_ = rows.Close()
	}
	for _, secret := range secrets {
		if bytes.Contains(dump, []byte(secret)) {
			t.Fatalf("plaintext %q persisted", secret)
		}
	}
}
