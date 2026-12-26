package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/internal/connector"
	"github.com/Aryagorjipour/surface/internal/hostport"
	"github.com/Aryagorjipour/surface/internal/transportadapters"
	"github.com/Aryagorjipour/surface/pkg/conv"
	"github.com/coder/websocket"
)

var (
	testAttemptBudget time.Duration
	testDialTimeout   time.Duration
	testAcceptPoll    time.Duration
	testPendingPoll   time.Duration
)

func setTestTimings(t *testing.T, budget, dial, poll time.Duration) {
	t.Helper()
	prevBudget, prevDial, prevPoll := testAttemptBudget, testDialTimeout, testAcceptPoll
	testAttemptBudget, testDialTimeout, testAcceptPoll = budget, dial, poll
	t.Cleanup(func() {
		testAttemptBudget, testDialTimeout, testAcceptPoll = prevBudget, prevDial, prevPoll
	})
}

func setTestPendingPoll(t *testing.T, poll time.Duration) {
	t.Helper()
	prev := testPendingPoll
	testPendingPoll = poll
	t.Cleanup(func() { testPendingPoll = prev })
}

func TestPathHarnesses(t *testing.T) {
	if conv.DefaultAttemptBudget != 20*time.Second {
		t.Fatalf("budget %s", conv.DefaultAttemptBudget)
	}
	if conv.DefaultDialTimeout != 2*time.Second {
		t.Fatalf("dial timeout %s", conv.DefaultDialTimeout)
	}
	if conv.DefaultAcceptPoll != time.Second {
		t.Fatalf("poll %s", conv.DefaultAcceptPoll)
	}
	setTestTimings(t, 6*time.Second, 800*time.Millisecond, 20*time.Millisecond)

	base, handlers := startPathConnector(t)
	punchAddr, packets := startPathPunch(t, handlers)
	const token = "dev"

	t.Run("lab", func(t *testing.T) {
		dialer, listener := startPathPair(t, base, token, "lab-alice", "lab-bob", punchAddr, "", punchAddr, "")
		before := packets.Load()
		go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
		acceptPath(t, base, token, listener)
		waitPathLine(t, dialer.buf, connectedPrompt(true), 2*time.Second)
		waitPathLine(t, listener.buf, connectedPrompt(false), 2*time.Second)
		if !exactLine(dialer.buf.String(), "accepted — dialing "+listener.app.listenAddr.String()) {
			t.Fatalf("dialer lines %q", dialer.buf.String())
		}
		assertPathConnected(t, dialer.buf, listener.buf)
		stdout := exchangePath(t, dialer.app, listener.app)
		if strings.Count(stdout, "peer: surface-round-trip") < 1 {
			t.Fatalf("stdout %q", stdout)
		}
		time.Sleep(200 * time.Millisecond)
		if packets.Load() != before {
			t.Fatalf("punch packets %d", packets.Load()-before)
		}
	})

	t.Run("ipv6", func(t *testing.T) {
		dialer := startPathSurface(t, base, token, "v6-alice", punchAddr, "", "[::1]:0")
		listener := startPathSurface(t, base, token, "v6-bob", punchAddr, "", "[::1]:0")
		before := packets.Load()
		go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
		acceptPath(t, base, token, listener)
		waitPathLine(t, dialer.buf, connectedPrompt(true), 2*time.Second)
		waitPathLine(t, listener.buf, connectedPrompt(false), 2*time.Second)
		if !strings.HasPrefix(listener.app.listenAddr.String(), "[::1]:") {
			t.Fatalf("listen %s", listener.app.listenAddr.String())
		}
		if !exactLine(dialer.buf.String(), "accepted — dialing "+listener.app.listenAddr.String()) {
			t.Fatalf("dialer lines %q", dialer.buf.String())
		}
		assertPathConnected(t, dialer.buf, listener.buf)
		stdout := exchangePath(t, dialer.app, listener.app)
		if strings.Count(stdout, "peer: surface-round-trip") < 1 {
			t.Fatalf("stdout %q", stdout)
		}
		time.Sleep(200 * time.Millisecond)
		if packets.Load() != before {
			t.Fatalf("punch packets %d", packets.Load()-before)
		}
	})

	t.Run("punch", func(t *testing.T) {
		dialer, listener := startPathPair(t, base, token, "punch-alice", "punch-bob", punchAddr, "", punchAddr, "")
		rewritePeer(t, listener.app, "127.0.0.1:1")
		go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
		acceptPath(t, base, token, listener)
		waitPathLine(t, dialer.buf, connectedPrompt(true), 3*time.Second)
		waitPathLine(t, listener.buf, connectedPrompt(false), 3*time.Second)
		assertPathConnected(t, dialer.buf, listener.buf)
		if !exactLine(dialer.buf.String(), "accepted — dialing 127.0.0.1:1") {
			t.Fatalf("dialed %q", dialer.buf.String())
		}
		stdout := exchangePath(t, dialer.app, listener.app)
		if strings.Count(stdout, "peer: surface-round-trip") < 1 {
			t.Fatalf("stdout %q", stdout)
		}
		body := getPath(t, dialer.app, "/peers/"+listener.app.peerKey())
		var peer struct {
			Address string `json:"address"`
		}
		if err := json.Unmarshal(body, &peer); err != nil {
			t.Fatal(err)
		}
		if peer.Address != "127.0.0.1:1" {
			t.Fatalf("lookup address %q body %s", peer.Address, body)
		}
		pending := getPath(t, listener.app, "/pending?key="+listener.app.peerKey())
		if bytes.Contains(pending, []byte("127.0.0.1:1")) && bytes.Contains(bytes.ToLower(pending), []byte("ticket")) {
			t.Fatalf("pending %s", pending)
		}
	})

	t.Run("relay", func(t *testing.T) {
		relayAddr, copied := startSplicer(t)
		dialer, listener := startPathPair(t, base, token, "relay-alice", "relay-bob", "", relayAddr, "", relayAddr)
		rewritePeer(t, listener.app, "127.0.0.1:1")
		go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
		acceptPath(t, base, token, listener)
		waitPathLine(t, dialer.buf, connectedPrompt(true), 3*time.Second)
		waitPathLine(t, listener.buf, connectedPrompt(false), 3*time.Second)
		assertPathConnected(t, dialer.buf, listener.buf)
		stdout := exchangePath(t, dialer.app, listener.app)
		if strings.Count(stdout, "peer: surface-round-trip") < 1 {
			t.Fatalf("stdout %q", stdout)
		}
		if bytes.Contains(copied.Bytes(), []byte("surface-round-trip")) {
			t.Fatal("spliced bytes contain surface-round-trip")
		}
	})

	t.Run("blocked unset", func(t *testing.T) {
		dialer, listener := startPathPair(t, base, token, "block-alice", "block-bob", "", "", "", "")
		rewritePeer(t, listener.app, "127.0.0.1:1")
		go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
		acceptPath(t, base, token, listener)
		waitPathLine(t, dialer.buf, connectedPrompt(true), 4*time.Second)
		waitPathLine(t, listener.buf, connectedPrompt(false), 4*time.Second)
		assertPathConnected(t, dialer.buf, listener.buf)
		if pathStatus(t, listener.app, listener.lastID) != "accepted" || bytes.Contains(getPath(t, listener.app, "/requests/"+listener.lastID), []byte("admission_proof")) {
			t.Fatalf("status %s body %s", pathStatus(t, listener.app, listener.lastID), getPath(t, listener.app, "/requests/"+listener.lastID))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, _, err := websocket.Dial(ctx, "ws://"+listener.app.listenAddr.String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.CloseNow()
	})

	t.Run("blocked one sided", func(t *testing.T) {
		relayAddr, _ := startSplicer(t)
		dialer, listener := startPathPair(t, base, token, "one-alice", "one-bob", "", relayAddr, "", "")
		rewritePeer(t, listener.app, "127.0.0.1:1")
		go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
		acceptPath(t, base, token, listener)
		waitPathLine(t, dialer.buf, connectedPrompt(true), 4*time.Second)
		waitPathLine(t, listener.buf, connectedPrompt(false), 4*time.Second)
		assertPathConnected(t, dialer.buf, listener.buf)
	})

	t.Run("blocked mismatched", func(t *testing.T) {
		left, _ := startSplicer(t)
		right, _ := startSplicer(t)
		dialer, listener := startPathPair(t, base, token, "mis-alice", "mis-bob", "", left, "", right)
		rewritePeer(t, listener.app, "127.0.0.1:1")
		go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
		acceptPath(t, base, token, listener)
		waitPathLine(t, dialer.buf, connectedPrompt(true), 4*time.Second)
		waitPathLine(t, listener.buf, connectedPrompt(false), 4*time.Second)
		assertPathConnected(t, dialer.buf, listener.buf)
	})

	t.Run("blocked not accepting", func(t *testing.T) {
		dialer, listener := startPathPair(t, base, token, "dead-alice", "dead-bob", "", "127.0.0.1:1", "", "127.0.0.1:1")
		rewritePeer(t, listener.app, "127.0.0.1:1")
		go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
		acceptPath(t, base, token, listener)
		waitPathLine(t, dialer.buf, connectedPrompt(true), 4*time.Second)
		waitPathLine(t, listener.buf, connectedPrompt(false), 4*time.Second)
		assertPathConnected(t, dialer.buf, listener.buf)
	})

	t.Run("reject", func(t *testing.T) {
		dialer, listener := startPathPair(t, base, token, "rej-alice", "rej-bob", "", "", "", "")
		stdout := captureStdout(t, func() {
			go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
			id := waitPathPending(t, listener)
			if err := listener.app.handleLine("reject " + id); err != nil {
				t.Fatal(err)
			}
			waitPathLine(t, listener.buf, "rejected", 2*time.Second)
			time.Sleep(300 * time.Millisecond)
		})
		if !exactLine(listener.buf.String(), "rejected") {
			t.Fatalf("listener %q", listener.buf.String())
		}
		if failureShown(listener.buf.String()) || failureShown(dialer.buf.String()) || failureShown(stdout) {
			t.Fatalf("unexpected failure listener %q dialer %q stdout %q", listener.buf.String(), dialer.buf.String(), stdout)
		}
		if !strings.Contains(stdout, "connect error: rejected") {
			t.Fatalf("stdout %q", stdout)
		}
	})

	t.Run("quit", func(t *testing.T) {
		dialer, listener := startPathPair(t, base, token, "quit-alice", "quit-bob", "", "", "", "")
		rewritePeer(t, listener.app, "127.0.0.1:1")
		go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
		acceptPath(t, base, token, listener)
		waitPathLine(t, dialer.buf, connectedPrompt(true), 4*time.Second)
		waitPathLine(t, listener.buf, connectedPrompt(false), 4*time.Second)
		if err := dialer.app.handleLine("quit"); err != nil && !errors.Is(err, errStop) {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond)
	})

	t.Run("punch before relay", func(t *testing.T) {
		relayAddr, accepts := listenRelayCount(t)
		dialer, listener := startPathPair(t, base, token, "both-alice", "both-bob", punchAddr, relayAddr, punchAddr, relayAddr)
		rewritePeer(t, listener.app, "127.0.0.1:1")
		go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
		acceptPath(t, base, token, listener)
		waitPathLine(t, dialer.buf, connectedPrompt(true), 3*time.Second)
		waitPathLine(t, listener.buf, connectedPrompt(false), 3*time.Second)
		if !exactLine(dialer.buf.String(), "accepted — dialing 127.0.0.1:1") {
			t.Fatalf("dialed %q", dialer.buf.String())
		}
		time.Sleep(200 * time.Millisecond)
		if n := accepts.Load(); n != 0 {
			t.Fatalf("relay accepted %d", n)
		}
	})

	t.Run("relay after punch miss", func(t *testing.T) {
		hole := startUDPBlackhole(t)
		missPunch, _ := startPathPunchNoted(t, handlers, hole)
		relayAddr, accepts := startCountingSplicer(t)
		dialer, listener := startPathPair(t, base, token, "miss-alice", "miss-bob", missPunch, relayAddr, missPunch, relayAddr)
		rewritePeer(t, listener.app, "127.0.0.1:1")
		go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
		acceptPath(t, base, token, listener)
		waitPathLine(t, dialer.buf, connectedPrompt(true), 3*time.Second)
		waitPathLine(t, listener.buf, connectedPrompt(false), 3*time.Second)
		if !exactLine(dialer.buf.String(), "accepted — dialing 127.0.0.1:1") {
			t.Fatalf("dialed %q", dialer.buf.String())
		}
		if n := accepts.Load(); n != 0 {
			t.Fatalf("legacy TCP relay accepted %d", n)
		}
	})

	t.Run("budget from accept", func(t *testing.T) {
		setTestTimings(t, 3*time.Second, 40*time.Millisecond, 400*time.Millisecond)
		dialer, listener := startPathPair(t, base, token, "bound-alice", "bound-bob", "", "", "", "")
		rewritePeer(t, listener.app, "127.0.0.1:1")
		go func() { _ = dialer.app.handleLine("connect " + listener.app.peerKey()) }()
		id := waitPathPending(t, listener)
		listener.lastID = id
		time.Sleep(30 * time.Millisecond)
		if err := listener.app.handleLine("accept " + id); err != nil {
			t.Fatal(err)
		}
		acceptedAt := time.Now()
		const slack = 80 * time.Millisecond
		limit := 500*time.Millisecond + slack
		dialerAt := waitPathLineAt(t, dialer.buf, connectedPrompt(true), 3*time.Second)
		listenerAt := waitPathLineAt(t, listener.buf, connectedPrompt(false), 3*time.Second)
		if d := dialerAt.Sub(acceptedAt); d > limit+2*time.Second {
			t.Fatalf("dialer outcome %s after accept, budget %s", d, 500*time.Millisecond)
		}
		if d := listenerAt.Sub(acceptedAt); d > limit+2*time.Second {
			t.Fatalf("listener outcome %s after accept, budget %s", d, 500*time.Millisecond)
		}
	})
}

type pathApp struct {
	app    *app
	buf    *lockedBuffer
	lastID string
}

func pathPendingPoll() time.Duration {
	if testPendingPoll > 0 {
		return testPendingPoll
	}
	return 20 * time.Millisecond
}

type connectorCounts struct {
	total   atomic.Int64
	ice     atomic.Int64
	limited atomic.Int64
}

type countWriter struct {
	http.ResponseWriter
	counts *connectorCounts
}

func (w countWriter) WriteHeader(code int) {
	if code == http.StatusTooManyRequests {
		w.counts.limited.Add(1)
	}
	w.ResponseWriter.WriteHeader(code)
}

func startPathConnector(t *testing.T) (string, *connector.Handlers) {
	t.Helper()
	base, h, _ := startPathConnectorLimits(t, 100000, 100000)
	return base, h
}

func startPathConnectorDefaultLimits(t *testing.T) (string, *connectorCounts) {
	t.Helper()
	cfg := connector.DefaultConfig()
	base, _, counts := startPathConnectorLimits(t, cfg.SourceAllowance, cfg.KeyAllowance)
	return base, counts
}

func startPathConnectorLimits(t *testing.T, source, keyAllow int) (string, *connector.Handlers, *connectorCounts) {
	t.Helper()
	dir := t.TempDir()
	key := bytes.Repeat([]byte("k"), 32)
	store, err := connector.Open(context.Background(), "file:"+filepath.Join(dir, "path.db"), "", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := connector.NewHandlers(store, nil, logger, nil)
	h.SetBearer("dev")
	cfg := connector.DefaultConfig()
	cfg.SourceAllowance = source
	cfg.KeyAllowance = keyAllow
	h.SetLimits(connector.NewLimits(cfg))
	mux := http.NewServeMux()
	h.Register(mux)
	counts := &connectorCounts{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		counts.total.Add(1)
		if strings.Contains(r.URL.Path, "/ice") {
			counts.ice.Add(1)
		}
		mux.ServeHTTP(countWriter{ResponseWriter: w, counts: counts}, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, h, counts
}

func startPathPunch(t *testing.T, h *connector.Handlers) (string, *atomic.Int64) {
	t.Helper()
	return startPathPunchNoted(t, h, "")
}

func startPathPunchNoted(t *testing.T, h *connector.Handlers, noted string) (string, *atomic.Int64) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	var packets atomic.Int64
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			packets.Add(1)
			if n == 16 && src != nil {
				addr := src.String()
				if noted != "" {
					addr = noted
				}
				h.NotePunch(append([]byte(nil), buf[:n]...), addr)
			}
		}
	}()
	return conn.LocalAddr().String(), &packets
}

func startUDPBlackhole(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 64*1024)
		for {
			if _, _, err := conn.ReadFromUDP(buf); err != nil {
				return
			}
		}
	}()
	return conn.LocalAddr().String()
}

type acceptCounter struct {
	net.Listener
	n *atomic.Int64
}

func (a *acceptCounter) Accept() (net.Conn, error) {
	conn, err := a.Listener.Accept()
	if err == nil {
		a.n.Add(1)
	}
	return conn, err
}

func startCountingSplicer(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var n atomic.Int64
	go serveSplice(&acceptCounter{Listener: ln, n: &n}, &lockedBuffer{})
	return ln.Addr().String(), &n
}

func startPathPair(t *testing.T, base, token, dialerKey, listenerKey, dialerPunch, dialerRelay, listenerPunch, listenerRelay string) (*pathApp, *pathApp) {
	t.Helper()
	dialer := startPathSurface(t, base, token, dialerKey, dialerPunch, dialerRelay, "127.0.0.1:0")
	listener := startPathSurface(t, base, token, listenerKey, listenerPunch, listenerRelay, "127.0.0.1:0")
	return dialer, listener
}

func startPathSurface(t *testing.T, base, token, key, punch, relay, bind string) *pathApp {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ln, err := net.Listen("tcp", bind)
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	buf := &lockedBuffer{}
	a := &app{
		base:         base,
		myKey:        key,
		listenAddr:   mustAddr(t, addr),
		token:        token,
		heartbeat:    time.Hour,
		resumeWindow: time.Minute,
		pendingPoll:  pathPendingPoll(),
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		ctx:          ctx,
		cancel:       cancel,
		presence:     "available",
		fromKey:      map[string]savedCaller{},
		punchAddr:    punch,
		relayAddr:    relay,
		out:          buf,
		maxChats:     4,
		pinsRoot:     t.TempDir(),
	}
	if testAttemptBudget > 0 || testDialTimeout > 0 || testAcceptPoll > 0 {
		a.setTimings(testAttemptBudget, testDialTimeout, testAcceptPoll)
	}
	a.initRegistry()
	go a.pumpEvents()
	go a.serveWS()
	waitPathListen(t, addr)
	if err := a.register("available"); err != nil {
		t.Fatal(err)
	}
	go a.pollPending()
	return &pathApp{app: a, buf: buf}
}

func waitPathListen(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("not listening on %s", addr)
}

func acceptPath(t *testing.T, base, token string, listener *pathApp) string {
	t.Helper()
	id := waitPathPending(t, listener)
	listener.lastID = id
	if err := listener.app.handleLine("accept " + id); err != nil {
		t.Fatal(err)
	}
	body := getPath(t, listener.app, "/requests/"+id)
	if pathStatus(t, listener.app, id) != "accepted" || bytes.Contains(body, []byte("admission_proof")) {
		t.Fatalf("accepted body %s", body)
	}
	return id
}

func waitPathPending(t *testing.T, listener *pathApp) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	key := listener.app.peerKey()
	for time.Now().Before(deadline) {
		body := getPath(t, listener.app, "/pending?key="+key)
		var rows []struct {
			ID string `json:"request_id"`
		}
		if err := json.Unmarshal(body, &rows); err == nil && len(rows) > 0 && rows[0].ID != "" {
			return rows[0].ID
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("no pending request")
	return ""
}

func pathStatus(t *testing.T, a *app, id string) string {
	t.Helper()
	var body struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(getPath(t, a, "/requests/"+id), &body); err != nil {
		t.Fatal(err)
	}
	return body.Status
}

func getPath(t *testing.T, a *app, path string) []byte {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, a.base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	session, err := a.ensureSession()
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Surface-Session", session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s status %d body %s", path, resp.StatusCode, body)
	}
	return body
}

func rewritePeer(t *testing.T, a *app, addr string) {
	t.Helper()
	if a == nil {
		t.Fatal("missing app")
	}
	if err := a.registerAt("available", addr); err != nil {
		t.Fatalf("rewrite %v", err)
	}
}

func waitPathLine(t *testing.T, buf *lockedBuffer, line string, d time.Duration) {
	t.Helper()
	waitPathLineAt(t, buf, line, d)
}

func waitPathLineAt(t *testing.T, buf *lockedBuffer, line string, d time.Duration) time.Time {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if exactLine(buf.String(), line) {
			return time.Now()
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("missing %q in %q", line, buf.String())
	return time.Time{}
}

func listenRelayCount(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepts atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			_ = conn.Close()
		}
	}()
	return ln.Addr().String(), &accepts
}

func assertPathConnected(t *testing.T, dialer, listener *lockedBuffer) {
	t.Helper()
	if !exactLine(dialer.String(), connectedPrompt(true)) || !exactLine(listener.String(), connectedPrompt(false)) {
		t.Fatalf("dialer %q listener %q", dialer.String(), listener.String())
	}
	if failureShown(dialer.String()) || failureShown(listener.String()) {
		t.Fatalf("failed dialer %q listener %q", dialer.String(), listener.String())
	}
}

func failureShown(text string) bool {
	return exactLine(text, "traversal failed") || exactLine(text, phraseRelayStopped) || exactLine(text, phraseNoRelay)
}

func exchangePath(t *testing.T, dialer, listener *app) string {
	t.Helper()
	return captureStdout(t, func() {
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) && (dialer.registry.Len() == 0 || listener.registry.Len() == 0) {
			time.Sleep(10 * time.Millisecond)
		}
		if dialer.registry.Len() == 0 || listener.registry.Len() == 0 {
			t.Fatal("not chatting")
		}
		if err := dialer.handleLine("surface-round-trip"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond)
	})
}

func mustAddr(t *testing.T, raw string) hostport.Addr {
	t.Helper()
	addr, err := hostport.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestDialWebSocketLocalhost(t *testing.T) {
	for _, bind := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(bind, func(t *testing.T) {
			ln, err := net.Listen("tcp", bind)
			if err != nil {
				t.Skip(err.Error())
			}
			mux := http.NewServeMux()
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				c, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				_ = c.Close(websocket.StatusNormalClosure, "")
			})
			srv := &http.Server{Handler: mux}
			go func() { _ = srv.Serve(ln) }()
			t.Cleanup(func() { _ = srv.Close() })

			deadline := time.Now().Add(2 * time.Second)
			for {
				probe, dialErr := net.DialTimeout("tcp", ln.Addr().String(), 50*time.Millisecond)
				if dialErr == nil {
					_ = probe.Close()
					break
				}
				if time.Now().After(deadline) {
					t.Fatal(dialErr)
				}
				time.Sleep(10 * time.Millisecond)
			}

			tcp, ok := ln.Addr().(*net.TCPAddr)
			if !ok || tcp.Port == 0 {
				t.Fatalf("listener %v", ln.Addr())
			}
			addr := mustAddr(t, net.JoinHostPort("localhost", strconv.Itoa(tcp.Port)))
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			conn, err := (&transportadapters.Direct{}).Dial(ctx, addr.String())
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
		})
	}
}
