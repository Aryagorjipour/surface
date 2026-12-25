package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/internal/session"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestSurfaceHelp(t *testing.T) {
	text := surfaceHelp()
	for _, want := range []string{
		"surface <connector-url> <my-key> [listen-addr]",
		"--heartbeat-interval", "30s",
		"--resume-window", "60s",
		"--pending-poll", "2s",
		"--max-chats", "4",
		"--insecure",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("help missing %q\n%s", want, text)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "--") && strings.Contains(strings.Fields(line)[0], "token") {
			t.Fatalf("flag name contains token: %s", line)
		}
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	err := run([]string{"--help"}, func(string) (string, bool) { return "", false }, logger, strings.NewReader(""))
	if !errors.Is(err, errHelp) {
		t.Fatalf("help: %v", err)
	}
}

func TestSurfaceJoinTokenOptional(t *testing.T) {
	var posts int
	var gotAuth, gotSession string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replyMockAuth(w, r) {
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/peers" {
			posts++
			gotAuth = r.Header.Get("Authorization")
			gotSession = r.Header.Get("X-Surface-Session")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	err := run([]string{srv.URL, "peer-key", "127.0.0.1:0"}, func(string) (string, bool) { return "", false }, logger, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if posts != 1 {
		t.Fatalf("open network posts %d", posts)
	}
	if gotAuth != "" {
		t.Fatalf("open network auth %q", gotAuth)
	}
	if gotSession == "" {
		t.Fatal("open network missing session")
	}

	posts = 0
	err = run([]string{srv.URL, "peer-key", "127.0.0.1:0"}, func(k string) (string, bool) {
		if k == "SURFACE_CONNECTOR_TOKEN" {
			return "surface-test-bearer", true
		}
		return "", false
	}, logger, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if posts != 1 {
		t.Fatalf("posts %d", posts)
	}
	if gotAuth != "Bearer surface-test-bearer" {
		t.Fatalf("auth %q", gotAuth)
	}
	if gotSession == "" {
		t.Fatal("join token missing session")
	}
}

func TestHeartbeatRepeatsPresence(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	var auths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replyMockAuth(w, r) {
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	a := &app{
		base:       srv.URL,
		myKey:      "busy-key",
		listenAddr: mustAddr(t, "203.0.113.10:10"),
		token:      "surface-test-bearer",
		presence:   "busy",
		ctx:        context.Background(),
		pinsRoot:   t.TempDir(),
	}
	if err := a.register("busy"); err != nil {
		t.Fatal(err)
	}
	if err := a.heartbeatOnce(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	got := append([]string(nil), bodies...)
	gotAuth := append([]string(nil), auths...)
	mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("posts %d", len(got))
	}
	for _, body := range got {
		if !strings.Contains(body, `"state":"busy"`) || strings.Contains(body, "available") {
			t.Fatalf("body %s", body)
		}
		if strings.Contains(body, "busy-key") || !strings.Contains(body, "203.0.113.10:10") {
			t.Fatalf("body %s", body)
		}
		if !strings.Contains(body, `"session_token":"mock-session"`) {
			t.Fatalf("missing session token %s", body)
		}
	}
	for _, auth := range gotAuth {
		if auth != "Bearer surface-test-bearer" {
			t.Fatalf("auth %q", auth)
		}
	}
	a.base = "http://127.0.0.1:1"
	if err := a.heartbeatOnce(); err == nil {
		t.Fatal("expected refresh error")
	}
}

func TestLogsOmitKeyAndAddress(t *testing.T) {
	const (
		key   = "peer-key-DO-NOT-LOG"
		addr  = "192.0.2.10:9001"
		token = "bearer-DO-NOT-LOG"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replyMockAuth(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/pending" {
			_, _ = w.Write([]byte("[]"))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	var buf lockedBuffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	err := run([]string{"--insecure", srv.URL, key, addr}, func(k string) (string, bool) {
		if k == "SURFACE_CONNECTOR_TOKEN" {
			return token, true
		}
		return "", false
	}, logger, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dead := "http://127.0.0.1:1"
	a := &app{
		base:       dead,
		myKey:      key,
		listenAddr: mustAddr(t, addr),
		token:      token,
		heartbeat:  20 * time.Millisecond,
		logger:     logger,
		ctx:        ctx,
		presence:   "available",
		pinsRoot:   t.TempDir(),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.heartbeatLoop()
	}()
	time.Sleep(60 * time.Millisecond)
	cancel()
	<-done

	text := buf.String()
	if !strings.Contains(text, "registered") || !strings.Contains(text, "heartbeat") {
		t.Fatalf("log missing class: %s", text)
	}
	for _, secret := range []string{key, addr, token, dead} {
		if strings.Contains(text, secret) {
			t.Fatalf("log contains %q\n%s", secret, text)
		}
	}
}

func TestRequestReadableFollowsStatus(t *testing.T) {
	const proof = "proof-DO-NOT-LOG"
	var status int
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replyMockAuth(w, r) {
			return
		}
		if r.URL.Path != "/requests/req-1" {
			t.Errorf("path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer surface-test-bearer" {
			t.Errorf("auth %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	var buf bytes.Buffer
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{
		base:     srv.URL,
		token:    "surface-test-bearer",
		ctx:      context.Background(),
		logger:   slog.New(slog.NewTextHandler(&buf, nil)),
		identity: priv,
	}
	status = http.StatusNotFound
	body = "request not found\n"
	if a.requestReadable("req-1") {
		t.Fatal("missing request was readable")
	}
	status = http.StatusOK
	body = `{"status":"accepted","admission_proof":"` + proof + `"}`
	if !a.requestReadable("req-1") {
		t.Fatal("accepted request was refused")
	}
	status = http.StatusOK
	body = `{"status":"pending"}`
	if a.requestReadable("req-1") {
		t.Fatal("pending request was readable")
	}
	if strings.Contains(buf.String(), proof) {
		t.Fatalf("log contains proof: %s", buf.String())
	}
}

func TestSurfacePathFlags(t *testing.T) {
	help := surfaceHelp()
	if !strings.Contains(help, "--relay") || !strings.Contains(help, "--punch") {
		t.Fatalf("help\n%s", help)
	}
	def, err := parseSurface([]string{"http://connector.example:8080", "alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if def.relay != "" || def.punch != "connector.example:8081" {
		t.Fatalf("defaults relay %q punch %q", def.relay, def.punch)
	}
	if def.maxChats != 4 {
		t.Fatalf("default maxChats %d", def.maxChats)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "surface.env")
	if err := os.WriteFile(path, []byte("SURFACE_RELAY=file-relay:1\nSURFACE_PUNCH=10.1.1.1:8081\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lookup := func(k string) (string, bool) {
		switch k {
		case "SURFACE_RELAY":
			return "env-relay:1", true
		case "SURFACE_PUNCH":
			return "10.2.2.2:9", true
		default:
			return "", false
		}
	}
	fromEnv, err := parseSurface([]string{"--config", path, "http://127.0.0.1:8080", "alice"}, lookup)
	if err != nil || fromEnv.relay != "env-relay:1" || fromEnv.punch != "10.2.2.2:9" {
		t.Fatalf("env %+v %v", fromEnv, err)
	}
	fromFlag, err := parseSurface([]string{"--config", path, "--relay", "flag-relay:1", "--punch", "10.3.3.3:9", "http://127.0.0.1:8080", "alice"}, lookup)
	if err != nil || fromFlag.relay != "flag-relay:1" || fromFlag.punch != "10.3.3.3:9" {
		t.Fatalf("flag %+v %v", fromFlag, err)
	}
	blank, err := parseSurface([]string{"--relay", " \t ", "--punch", "  ", "http://connector.example:8080", "alice"}, nil)
	if err != nil || blank.relay != "" || blank.punch != "" {
		t.Fatalf("blank %+v %v", blank, err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replyMockAuth(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var runErr error
	text := captureStdout(t, func() {
		runErr = run([]string{srv.URL, "alice", "127.0.0.1:0"}, func(k string) (string, bool) {
			if k == "SURFACE_CONNECTOR_TOKEN" {
				return "dev", true
			}
			return "", false
		}, logger, strings.NewReader("quit\n"))
	})
	if runErr != nil {
		t.Fatal(runErr)
	}
	for _, word := range []string{"lookup", "connect", "accept", "reject", "quit"} {
		if !strings.Contains(text, word) {
			t.Fatalf("commands missing %s\n%s", word, text)
		}
	}
}

func TestMaxChatsConfig(t *testing.T) {
	def, err := parseSurface([]string{"http://connector.example:8080", "alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if def.maxChats != 4 {
		t.Fatalf("default %d", def.maxChats)
	}

	fromFlag, err := parseSurface([]string{"--max-chats", "2", "http://connector.example:8080", "alice"}, nil)
	if err != nil || fromFlag.maxChats != 2 {
		t.Fatalf("flag %+v %v", fromFlag, err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "surface.env")
	if err := os.WriteFile(path, []byte("SURFACE_MAX_CHATS=5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fromFile, err := parseSurface([]string{"--config", path, "http://127.0.0.1:8080", "alice"}, nil)
	if err != nil || fromFile.maxChats != 5 {
		t.Fatalf("file %+v %v", fromFile, err)
	}

	lookup := func(k string) (string, bool) {
		if k == "SURFACE_MAX_CHATS" {
			return "3", true
		}
		return "", false
	}
	fromEnv, err := parseSurface([]string{"--config", path, "http://127.0.0.1:8080", "alice"}, lookup)
	if err != nil || fromEnv.maxChats != 3 {
		t.Fatalf("env %+v %v", fromEnv, err)
	}
	flagWins, err := parseSurface([]string{"--config", path, "--max-chats", "8", "http://127.0.0.1:8080", "alice"}, lookup)
	if err != nil || flagWins.maxChats != 8 {
		t.Fatalf("flag over env %+v %v", flagWins, err)
	}

	for _, raw := range []string{"0", "-1", "nope"} {
		_, err := parseSurface([]string{"--max-chats", raw, "http://connector.example:8080", "alice"}, nil)
		if err == nil || !strings.Contains(err.Error(), "SURFACE_MAX_CHATS not a positive integer") {
			t.Fatalf("raw %q: %v", raw, err)
		}
	}
	_, err = parseSurface([]string{"--config", path, "http://127.0.0.1:8080", "alice"}, func(k string) (string, bool) {
		if k == "SURFACE_MAX_CHATS" {
			return "0", true
		}
		return "", false
	})
	if err == nil || !strings.Contains(err.Error(), "SURFACE_MAX_CHATS not a positive integer") {
		t.Fatalf("env zero: %v", err)
	}
}

func TestConnectSkippedAtCapacity(t *testing.T) {
	var connects int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/connect" {
			connects++
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &app{
		base:     srv.URL,
		myKey:    "bob",
		token:    "dev",
		ctx:      ctx,
		cancel:   cancel,
		maxChats: 1,
	}
	a.initRegistry()
	_ = attachPipe(t, a.registry, "req-a", "alice")
	if err := a.handleLine("connect carol"); err != nil {
		t.Fatal(err)
	}
	if connects != 0 {
		t.Fatalf("connect posted %d times", connects)
	}
}

func TestAcceptSkippedAtCapacity(t *testing.T) {
	var accepts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/accept") {
			accepts++
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &app{base: srv.URL, token: "dev", ctx: ctx, cancel: cancel, maxChats: 1}
	a.initRegistry()
	_ = attachPipe(t, a.registry, "req-a", "alice")
	if err := a.handleLine("accept req-b"); err != nil {
		t.Fatal(err)
	}
	if accepts != 0 {
		t.Fatalf("accept posted %d times", accepts)
	}
}

func TestAcceptWhileFocusedHitsConnector(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := session.PublicText(priv.PublicKey())
	var accepts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replyMockAuth(w, r) {
			return
		}
		if strings.HasSuffix(r.URL.Path, "/accept") {
			accepts++
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &app{
		base:     srv.URL,
		myKey:    "focused",
		token:    "dev",
		ctx:      ctx,
		cancel:   cancel,
		maxChats: 4,
		identity: priv,
		pinsRoot: t.TempDir(),
		fromKey:  map[string]savedCaller{"req-b": {name: "alice", identity: pub}},
	}
	a.initRegistry()
	_ = attachPipe(t, a.registry, "req-a", "alice")
	_ = a.handleLine("accept req-b")
	if accepts != 1 {
		t.Fatalf("accept posted %d times", accepts)
	}
}

func TestHandleLineQuitEndsOnlyFocused(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &app{ctx: ctx, cancel: cancel, maxChats: 4, resumeWindow: time.Minute}
	a.initRegistry()
	go a.pumpEvents()
	first := attachPipe(t, a.registry, "req-a", "alice")
	second := attachPipe(t, a.registry, "req-b", "bob")
	if err := a.handleLine("/quit"); err != nil {
		t.Fatal(err)
	}
	waitGone(t, a.registry, second.ID())
	if !a.registry.Has(first.ID()) {
		t.Fatal("quit closed the unfocused conversation")
	}
}

func TestConnectReportsRateLimit(t *testing.T) {
	prev := loadAcceptPoll()
	setAcceptPoll(time.Millisecond)
	t.Cleanup(func() { setAcceptPoll(prev) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replyMockAuth(w, r) {
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/peers/alice":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"key":"alice","address":"127.0.0.1:9001","state":"available"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/connect":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"request_id":"req-1","status":"pending"}`))
		default:
			http.Error(w, "too many requests", http.StatusTooManyRequests)
		}
	}))
	defer srv.Close()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{
		base:       srv.URL,
		myKey:      "bob",
		listenAddr: mustAddr(t, "127.0.0.1:9002"),
		token:      "dev",
		ctx:        context.Background(),
		identity:   priv,
		pinsRoot:   t.TempDir(),
	}
	err = a.doConnect("alice")
	if err == nil || err.Error() != "too many requests" {
		t.Fatalf("connect: %v", err)
	}
}

func TestAcceptReportsRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replyMockAuth(w, r) {
			return
		}
		http.Error(w, "too many requests", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{base: srv.URL, token: "dev", ctx: context.Background(), identity: priv}
	if err := a.postAction("req-1", "accept"); err == nil || err.Error() != "too many requests" {
		t.Fatalf("accept: %v", err)
	}
}

func TestPendingRateLimitIsNotADecodeError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replyMockAuth(w, r) {
			return
		}
		http.Error(w, "too many requests", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	var buf lockedBuffer
	ctx, cancel := context.WithCancel(context.Background())
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{
		base:        srv.URL,
		myKey:       "alice",
		token:       "dev",
		pendingPoll: 5 * time.Millisecond,
		logger:      slog.New(slog.NewTextHandler(&buf, nil)),
		ctx:         ctx,
		identity:    priv,
		pinsRoot:    t.TempDir(),
	}
	go a.pollPending()
	deadline := time.Now().Add(time.Second)
	for !strings.Contains(buf.String(), "too many requests") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	text := buf.String()
	if strings.Contains(text, "decode pending") {
		t.Fatalf("rate limit logged as a decode error: %s", text)
	}
	if !strings.Contains(text, "too many requests") {
		t.Fatalf("log: %s", text)
	}
}

func TestLimitLaunchAndAudit(t *testing.T) {
	t.Chdir(t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fresh := func() *app {
		return &app{ctx: ctx, cancel: cancel, maxChats: 4, auditShow: 10}
	}
	first := fresh()
	first.loadSavedLimit()
	if first.maxChats != 4 || first.savedPresent {
		t.Fatalf("start %+v", first.maxChats)
	}
	if err := first.setSessionLimit(6); err != nil {
		t.Fatal(err)
	}
	first.saveSessionLimit("")
	second := fresh()
	second.loadSavedLimit()
	if second.maxChats != 6 || !second.savedPresent {
		t.Fatalf("file start %d present %v", second.maxChats, second.savedPresent)
	}
	doc, err := os.ReadFile("surface-limits/config.json")
	if err != nil {
		t.Fatal(err)
	}
	named := fresh()
	named.maxChats = 2
	named.maxNamed = true
	named.loadSavedLimit()
	if named.maxChats != 2 {
		t.Fatalf("named %d", named.maxChats)
	}
	after, err := os.ReadFile("surface-limits/config.json")
	if err != nil || string(after) != string(doc) {
		t.Fatal("named launch wrote the file")
	}
	both := captureStdout(t, func() {
		if err := named.handleLine("/limit"); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(both, "session limit 2") || !strings.Contains(both, "saved limit 6") {
		t.Fatalf("both %q", both)
	}
	if err := named.handleLine("/limit 8"); err != nil {
		t.Fatal(err)
	}
	if named.maxChats != 8 {
		t.Fatalf("session %d", named.maxChats)
	}
	if _, err := os.Stat("surface-limits/config.json"); err != nil {
		t.Fatal(err)
	}
	still, _ := os.ReadFile("surface-limits/config.json")
	if string(still) != string(doc) {
		t.Fatal("/limit 8 wrote the file")
	}
	saved := captureStdout(t, func() {
		if err := named.handleLine("/limit save desk"); err != nil {
			t.Fatal(err)
		}
	})
	body, _ := os.ReadFile("surface-limits/config.json")
	if !strings.Contains(string(body), `"reason":"desk"`) {
		t.Fatalf("save %s out %s", body, saved)
	}
	empty := fresh()
	text := captureStdout(t, func() {
		if err := empty.handleLine("/audit"); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(text, "no saved changes") {
		t.Fatalf("empty %q", text)
	}
	loaded := fresh()
	loaded.loadSavedLimit()
	prev := loaded.auditShow
	bad := captureStdout(t, func() {
		_ = loaded.handleLine("/audit 0")
		_ = loaded.handleLine("/audit 101")
	})
	if !strings.Contains(bad, "show the most recent 1 to 100 entries") || loaded.auditShow != prev {
		t.Fatalf("count %d out %q", loaded.auditShow, bad)
	}
	one := captureStdout(t, func() {
		_ = loaded.handleLine("/audit 1")
	})
	if strings.Count(one, "\n") != 0 && len(strings.Fields(one)) < 3 {
		t.Fatalf("one %q", one)
	}
	for loaded.savedVersion < 12 {
		n := 5
		if loaded.maxChats == 5 {
			n = 7
		}
		_ = loaded.setSessionLimit(n)
		loaded.saveSessionLimit("")
	}
	shown := captureStdout(t, func() {
		loaded.auditShow = 10
		_ = loaded.handleLine("/audit")
	})
	lines := strings.Split(strings.TrimSpace(shown), "\n")
	if len(lines) != 10 {
		t.Fatalf("lines %d %q", len(lines), shown)
	}
	if !strings.HasPrefix(lines[0], "12 ") {
		t.Fatalf("order %q", lines[0])
	}
	peer := fresh()
	peer.loadSavedLimit()
	_ = peer.setSessionLimit(1)
	mine := fresh()
	mine.loadSavedLimit()
	mine.initRegistry()
	_ = mine.setSessionLimit(9)
	attachPipe(t, mine.registry, "req-a", "amy")
	attachPipe(t, mine.registry, "req-b", "bea")
	peer.saveSessionLimit("winner")
	conflict := captureStdout(t, func() {
		mine.saveSessionLimit("loser")
	})
	if !strings.Contains(conflict, "saved limit changed in another session; latest values loaded") {
		t.Fatalf("conflict %q", conflict)
	}
	if mine.maxChats != peer.savedLimit {
		t.Fatalf("session %d saved %d", mine.maxChats, peer.savedLimit)
	}
	if mine.limitWarn != "open chats stay open; new chats are blocked" {
		t.Fatalf("warning %q", mine.limitWarn)
	}
}

func TestSurfaceListenTLS(t *testing.T) {
	var posts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replyMockAuth(w, r) {
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/peers" {
			posts++
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	token := func(k string) (string, bool) {
		if k == "SURFACE_CONNECTOR_TOKEN" {
			return "surface-test-bearer", true
		}
		return "", false
	}

	err := run([]string{srv.URL, "peer-key", "0.0.0.0:0"}, token, logger, strings.NewReader(""))
	if err == nil || !strings.Contains(err.Error(), "0.0.0.0:0") || !strings.Contains(err.Error(), "--insecure") {
		t.Fatalf("public cleartext: %v", err)
	}
	if posts != 0 {
		t.Fatalf("public cleartext posted %d", posts)
	}

	err = run([]string{srv.URL, "peer-key", ":0"}, token, logger, strings.NewReader(""))
	if err == nil || !strings.Contains(err.Error(), "--insecure") {
		t.Fatalf("empty host: %v", err)
	}

	err = run([]string{"--insecure", srv.URL, "peer-key", "0.0.0.0:0"}, token, logger, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if posts != 1 {
		t.Fatalf("insecure posts %d", posts)
	}

	posts = 0
	err = run([]string{srv.URL, "peer-key", "0.0.0.0:0"}, func(k string) (string, bool) {
		if k == "SURFACE_CONNECTOR_TOKEN" {
			return "surface-test-bearer", true
		}
		if k == "SURFACE_INSECURE" {
			return "1", true
		}
		return "", false
	}, logger, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if posts != 1 {
		t.Fatalf("env insecure posts %d", posts)
	}

	posts = 0
	err = run([]string{srv.URL, "peer-key", "127.0.0.1:0"}, token, logger, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if posts != 1 {
		t.Fatalf("loopback posts %d", posts)
	}

	posts = 0
	err = run([]string{srv.URL, "peer-key", "[::1]:0"}, token, logger, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if posts != 1 {
		t.Fatalf("ipv6 loopback posts %d", posts)
	}

	cfg, err := parseSurface([]string{"--insecure", "http://127.0.0.1:8080", "alice"}, nil)
	if err != nil || !cfg.insecure {
		t.Fatalf("parse insecure %+v %v", cfg.insecure, err)
	}
}
