package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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
	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/Aryagorjipour/surface/pkg/session"
)

type fedPathNet struct {
	base string
	db   string
	h    *connector.Handlers
	srv  *httptest.Server
	key  ed25519.PrivateKey
}

func startFedPathConnector(t *testing.T) *fedPathNet {
	t.Helper()
	dir := t.TempDir()
	db := filepath.Join(dir, "fed.db")
	store, err := connector.Open(context.Background(), "file:"+db, "", bytes.Repeat([]byte("k"), 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	h := connector.NewHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	h.SetBearer("dev")
	cfg := connector.DefaultConfig()
	cfg.SourceAllowance = 100000
	cfg.KeyAllowance = 100000
	h.SetLimits(connector.NewLimits(cfg))
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fedPathNet{base: srv.URL, db: db, h: h, srv: srv, key: priv}
}

func enableFed(t *testing.T, n *fedPathNet, allow string) {
	t.Helper()
	cfg, err := connector.LoadFederation(func(name string) (string, bool) {
		switch name {
		case "SURFACE_FEDERATION_KEY":
			return base64.StdEncoding.EncodeToString(n.key.Seed()), true
		default:
			return "", false
		}
	}, "file:"+n.db, true, n.base, allow, "")
	if err != nil {
		t.Fatal(err)
	}
	n.h.SetFederation(cfg)
}

func TestFederatedDirectChat(t *testing.T) {
	setTestTimings(t, 8*time.Second, 400*time.Millisecond, 20*time.Millisecond)
	setTestPendingPoll(t, 20*time.Millisecond)
	a := startFedPathConnector(t)
	b := startFedPathConnector(t)
	enableFed(t, a, b.base)
	enableFed(t, b, a.base)

	dialer := startPathSurface(t, a.base, "dev", "fed-alice", "", "", "127.0.0.1:0")
	listener := startPathSurface(t, b.base, "dev", "fed-bob", "", "", "127.0.0.1:0")
	remote := listener.app.peerKey() + "@" + b.base

	p, err := dialer.app.lookup(remote)
	if err != nil {
		t.Fatal(err)
	}
	if p.Identity != listener.app.peerKey() {
		t.Fatalf("lookup %+v", p)
	}

	go func() { _ = dialer.app.handleLine("connect " + remote) }()
	acceptPath(t, b.base, "dev", listener)
	waitPathLine(t, dialer.buf, connectedPrompt(true), 6*time.Second)
	waitPathLine(t, listener.buf, connectedPrompt(false), 6*time.Second)
	assertPathConnected(t, dialer.buf, listener.buf)

	const secret = "fed-secret-chat-line-xyzzy"
	if err := dialer.app.handleLine(secret); err != nil {
		t.Fatal(err)
	}
	waitLine(t, listener.app, secret)
	if err := listener.app.handleLine("fed-reply-line"); err != nil {
		t.Fatal(err)
	}
	waitLine(t, dialer.app, "fed-reply-line")

	assertNoChatPlaintext(t, a.db, secret, "fed-reply-line")
	assertNoChatPlaintext(t, b.db, secret, "fed-reply-line")
}

func TestFederatedKeySubstitutionRefused(t *testing.T) {
	a := startFedPathConnector(t)
	other := mustPublicText(t)
	want := mustPublicText(t)
	rogue := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/fed/v1/peers/") {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"key":      other,
			"identity": other,
			"address":  "127.0.0.1:9",
			"state":    "available",
		})
	}))
	t.Cleanup(rogue.Close)
	enableFed(t, a, rogue.URL)

	dialer := startPathSurface(t, a.base, "dev", "fed-sub-alice", "", "", "127.0.0.1:0")
	remote := want + "@" + rogue.URL
	var lookupErr error
	out := captureStdout(t, func() {
		_, lookupErr = dialer.app.lookup(remote)
	})
	if lookupErr == nil {
		t.Fatal("substituted identity was accepted")
	}
	if !strings.Contains(lookupErr.Error(), connectorclient.ErrIdentityMismatch.Error()) {
		t.Fatalf("err %v", lookupErr)
	}
	if !strings.Contains(out, "WARNING: remote connector returned a different identity key") {
		t.Fatalf("missing warning %q", out)
	}
}

func mustPublicText(t *testing.T) string {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return session.PublicText(priv.PublicKey())
}

func assertNoChatPlaintext(t *testing.T, db string, lines ...string) {
	t.Helper()
	raw, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		if bytes.Contains(raw, []byte(line)) {
			t.Fatalf("chat plaintext %q stored in %s", line, db)
		}
	}
}
