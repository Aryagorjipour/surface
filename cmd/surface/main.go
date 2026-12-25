package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"log/slog"

	"github.com/Aryagorjipour/surface/internal/hostport"
	"github.com/Aryagorjipour/surface/internal/mailbox"
	"github.com/Aryagorjipour/surface/internal/session"
	"github.com/Aryagorjipour/surface/internal/shared"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/coder/websocket"
	"github.com/mattn/go-isatty"
)

type peer struct {
	Key      string `json:"key"`
	Address  string `json:"address"`
	State    string `json:"state"`
	Identity string `json:"identity"`
}

type connectResp struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
}

type savedCaller struct {
	name     string
	identity string
}

type handshakeBind struct {
	callerID string
	targetID string
}

type app struct {
	base         string
	myKey        string
	listenAddr   hostport.Addr
	token        string
	heartbeat    time.Duration
	resumeWindow time.Duration
	pendingPoll  time.Duration
	logger       *slog.Logger
	ctx          context.Context
	cancel       context.CancelFunc
	identity     *ecdh.PrivateKey
	direct       shared.CertPair
	directSecure bool
	directRoots  *x509.CertPool

	mu           sync.Mutex
	presence     string
	fromKey      map[string]savedCaller
	handIDs      map[string]handshakeBind
	gate         Gate
	registry     *Registry
	maxChats     int
	maxNamed     bool
	limitsRoot   string
	savedPresent bool
	savedLimit   int
	savedVersion int
	auditRows    []auditEntry
	auditShow    int
	limitWarn    string
	limitLevel   toastLevel
	limitToast   string
	limitToasts  []string
	punchAddr    string
	relayAddr    string
	out          io.Writer
	deskCh       chan tea.Msg
	box          *mailbox.Box
	labels       map[string]string
	sessionToken string
	sessionExp   time.Time
	pinsRoot     string
	pinsLoaded   bool
	pinnedKeys   map[string]struct{}
	pinRedirects map[string]string
	pendingPins  map[string]pendingPin
	seenInvites  map[string]bool
	heldInvites  map[string]savedCaller
	warnedInvite map[string]bool
}

func main() {
	logger := shared.NewLogger("surface")
	if stdinTerminal(os.Stdin) {
		out := discardWhenTerminal(os.Stderr, isatty.IsTerminal(os.Stderr.Fd()))
		logger = slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: slog.LevelInfo})).With("service", "surface")
	}
	err := run(os.Args[1:], os.LookupEnv, logger, os.Stdin)
	if errors.Is(err, errHelp) {
		fmt.Print(surfaceHelp())
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
}

func run(args []string, lookup func(string) (string, bool), logger *slog.Logger, stdin io.Reader) error {
	cfg, err := parseSurface(args, lookup)
	if err != nil {
		return err
	}
	if len(cfg.rest) < 2 {
		return errors.New("usage: surface <connector-url> <my-key> [listen-addr]")
	}
	token, _ := lookup("SURFACE_CONNECTOR_TOKEN")
	token = strings.TrimSpace(token)
	rawListen := "127.0.0.1:9001"
	if len(cfg.rest) > 2 {
		rawListen = cfg.rest[2]
	}
	listenAddr, err := hostport.Parse(rawListen)
	if err != nil {
		return err
	}
	if err := shared.RequireListenTLS(listenAddr.String(), cfg.direct, cfg.insecure); err != nil {
		return err
	}
	identity, err := loadIdentity(lookup, cfg.rest[1])
	if err != nil {
		return err
	}
	roots, err := loadDirectRoots(cfg.directCA)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	endpoint, _ := lookup("OTEL_EXPORTER_OTLP_ENDPOINT")
	shutdown, traceErr := shared.InitOTEL(ctx, "surface", logger, endpoint)
	if traceErr != nil {
		logger.Warn("otel init failed, continuing without traces", "err", traceErr)
	} else {
		defer func() {
			if err := shutdown(context.Background()); err != nil {
				logger.Warn("otel shutdown", "err", err)
			}
		}()
	}
	a := &app{
		base:         strings.TrimRight(cfg.rest[0], "/"),
		myKey:        cfg.rest[1],
		listenAddr:   listenAddr,
		token:        token,
		heartbeat:    cfg.heartbeat,
		resumeWindow: cfg.resume,
		pendingPoll:  cfg.pending,
		logger:       logger,
		ctx:          ctx,
		cancel:       cancel,
		presence:     "available",
		identity:     identity,
		direct:       cfg.direct,
		directSecure: cfg.direct.Cert != "",
		directRoots:  roots,
		fromKey:      map[string]savedCaller{},
		punchAddr:    cfg.punch,
		relayAddr:    cfg.relay,
		maxChats:     cfg.maxChats,
		maxNamed:     cfg.maxNamed,
	}
	a.initRegistry()
	a.loadSavedLimit()
	if err := a.loadPins(); err != nil {
		return err
	}
	if err := a.openBox(cfg.mailbox); err != nil {
		return err
	}
	a.gate.readable = a.requestReadable
	go a.pumpEvents()
	go a.serveWS()
	if err := a.register("available"); err != nil {
		return err
	}
	a.syncBoxSession()
	logger.Info("registered")
	if stdinTerminal(stdin) {
		a.deskCh = make(chan tea.Msg, 256)
	}
	a.collect()
	go a.pollPending()
	go a.heartbeatLoop()
	if a.deskCh != nil {
		return a.serveDesk(stdin, os.Stdout)
	}

	fmt.Println("commands: lookup <key> | connect <key> | accept <id> | reject <id> | fingerprint [key] | label <name> <key> | trust <name> | quit")
	fmt.Println("(in chat: type messages; /chats /focus /quit; lobby verbs still work)")

	sc := bufio.NewScanner(stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if err := a.handleLine(line); err != nil {
			if errors.Is(err, errStop) {
				return nil
			}
			return err
		}
	}
	return sc.Err()
}

func (a *app) handleLine(line string) error {
	a.initRegistry()
	if a.mailboxBox() != nil {
		handled, err := a.dispatchMailbox(line)
		if err != nil || handled {
			return err
		}
	}
	if cmd, ok := parseChatCommand(line); ok {
		return a.dispatchChatCommand(cmd)
	}
	verb, rest, lobby := parseLobbyVerb(line)
	if lobby {
		return a.handleLobbyVerb(verb, rest)
	}
	if focused, ok := a.registry.Focused(); ok {
		if err := focused.SendText(line); err != nil {
			a.println("send failed:", err)
		}
		return nil
	}
	a.println("unknown command")
	return nil
}

func parseChatCommand(line string) (chatCommand, bool) {
	parts := strings.Fields(line)
	if len(parts) == 0 {
		return chatCommand{}, false
	}
	switch parts[0] {
	case "/chats":
		return chatCommand{kind: chatCmdChats}, true
	case "/focus":
		ref := ""
		if len(parts) > 1 {
			ref = parts[1]
		}
		return chatCommand{kind: chatCmdFocus, ref: ref}, true
	case "/quit":
		return chatCommand{kind: chatCmdQuit}, true
	case "/limit":
		return parseLimitCommand(line)
	case "/audit":
		return parseAuditCommand(line)
	default:
		return chatCommand{}, false
	}
}

func parseLimitCommand(line string) (chatCommand, bool) {
	fields := strings.Fields(line)
	if len(fields) == 1 {
		return chatCommand{kind: chatCmdLimit}, true
	}
	if fields[1] == "save" {
		reason := ""
		if idx := strings.Index(line, "save"); idx >= 0 {
			reason = strings.TrimSpace(line[idx+len("save"):])
		}
		return chatCommand{kind: chatCmdLimitSave, ref: reason}, true
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil || len(fields) != 2 {
		return chatCommand{kind: chatCmdLimitBad}, true
	}
	return chatCommand{kind: chatCmdLimitSet, n: n}, true
}

func parseAuditCommand(line string) (chatCommand, bool) {
	fields := strings.Fields(line)
	if len(fields) == 1 {
		return chatCommand{kind: chatCmdAudit}, true
	}
	if fields[1] == "apply" && len(fields) == 3 {
		n, err := strconv.Atoi(fields[2])
		if err != nil {
			return chatCommand{kind: chatCmdAuditBad}, true
		}
		return chatCommand{kind: chatCmdAuditApply, n: n}, true
	}
	if len(fields) == 2 {
		n, err := strconv.Atoi(fields[1])
		if err != nil {
			return chatCommand{kind: chatCmdAuditBad}, true
		}
		return chatCommand{kind: chatCmdAuditCount, n: n}, true
	}
	return chatCommand{kind: chatCmdAuditBad}, true
}

func parseLobbyVerb(line string) (string, []string, bool) {
	parts := strings.Fields(line)
	if len(parts) == 0 {
		return "", nil, false
	}
	switch parts[0] {
	case "quit", "exit", "lookup", "connect", "accept", "reject", "fingerprint", "label", "trust":
		return parts[0], parts[1:], true
	default:
		return "", nil, false
	}
}

type chatCmdKind uint8

const (
	chatCmdChats chatCmdKind = iota
	chatCmdFocus
	chatCmdQuit
	chatCmdLimit
	chatCmdLimitSet
	chatCmdLimitBad
	chatCmdLimitSave
	chatCmdAudit
	chatCmdAuditCount
	chatCmdAuditBad
	chatCmdAuditApply
)

type chatCommand struct {
	kind chatCmdKind
	ref  string
	n    int
}

func (a *app) dispatchChatCommand(cmd chatCommand) error {
	switch cmd.kind {
	case chatCmdChats:
		lines := a.registry.StatusLines()
		if len(lines) == 0 {
			a.println("(no chats)")
			break
		}
		for _, line := range lines {
			a.println(line)
		}
	case chatCmdFocus:
		if err := a.registry.FocusRef(cmd.ref); err != nil {
			a.println("focus error:", err)
		}
	case chatCmdQuit:
		if c, ok := a.registry.Focused(); ok {
			c.Quit()
		}
	case chatCmdLimit:
		a.printLimit()
	case chatCmdLimitSet:
		if err := a.setSessionLimit(cmd.n); err != nil {
			a.println(err.Error())
		}
	case chatCmdLimitBad:
		a.println(errLimitRange.Error())
	case chatCmdLimitSave:
		a.saveSessionLimit(cmd.ref)
	case chatCmdAudit:
		if a.auditShow == 0 {
			a.auditShow = 10
		}
		a.showAudit(a.auditShow)
	case chatCmdAuditCount:
		a.showAudit(cmd.n)
	case chatCmdAuditBad:
		a.println(errAuditCount.Error())
	case chatCmdAuditApply:
		a.applyAudit(cmd.n)
	}
	return nil
}

func (a *app) handleLobbyVerb(verb string, rest []string) error {
	switch verb {
	case "quit", "exit":
		a.cancel()
		return errStop
	case "lookup":
		if len(rest) < 1 {
			a.println("usage: lookup <key>")
			return nil
		}
		p, err := a.lookup(rest[0])
		if err != nil {
			a.println("lookup error:", err)
			return nil
		}
		if a.deskCh != nil {
			a.note(note{kind: noteLookup, key: p.Key, state: p.State, address: p.Address, text: fmt.Sprintf("peer: %+v", p)})
		} else {
			fmt.Printf("peer: %+v\n", p)
		}
		if print, ferr := fingerprintOf(presentedKey(p)); ferr == nil {
			a.println("fingerprint", print)
		}
	case "connect":
		if len(rest) < 1 {
			a.println("usage: connect <key>")
			return nil
		}
		if a.registry.AtCapacity() {
			a.println("new chats are blocked")
			a.markPhase(phaseLobby)
			return nil
		}
		if err := a.doConnect(rest[0]); err != nil {
			a.println("connect error:", err)
			a.markPhase(phaseLobby)
		}
	case "fingerprint":
		ref := ""
		if len(rest) > 0 {
			ref = rest[0]
		}
		a.showFingerprint(ref)
	case "label":
		if len(rest) != 2 {
			a.println("usage: label <name> <key>")
			return nil
		}
		if err := a.bindLabel(rest[0], rest[1]); err != nil {
			a.println("label error:", err)
			return nil
		}
		a.println("labeled", rest[0])
	case "trust":
		if len(rest) != 1 {
			a.println("usage: trust <name>")
			return nil
		}
		if err := a.acceptPin(rest[0]); err != nil {
			a.println("trust error:", err)
			return nil
		}
		a.println("trusted", rest[0])
	case "accept":
		if len(rest) < 1 {
			a.println("usage: accept <request-id>")
			return nil
		}
		_ = a.acceptRequest(rest[0])
	case "reject":
		if len(rest) < 1 {
			a.println("usage: reject <request-id>")
			return nil
		}
		_ = a.rejectRequest(rest[0])
	default:
		a.println("unknown command")
	}
	return nil
}

var errStop = errors.New("stop")

func (a *app) drain(body io.ReadCloser) {
	if body == nil {
		return
	}
	if _, err := io.Copy(io.Discard, body); err != nil {
		a.logger.Warn("drain response")
	}
	if err := body.Close(); err != nil {
		a.logger.Warn("close response")
	}
}

func (a *app) do(method, url string, body []byte) (*http.Response, error) {
	ctx := context.Background()
	if a != nil && a.ctx != nil {
		ctx = a.ctx
	}
	return a.doCtx(ctx, method, url, body)
}

func (a *app) doCtx(ctx context.Context, method, url string, body []byte) (*http.Response, error) {
	return a.doAuth(ctx, method, url, body, true)
}

func (a *app) doAuth(ctx context.Context, method, url string, body []byte, retry bool) (*http.Response, error) {
	authPath := strings.Contains(url, "/auth/challenge") || strings.Contains(url, "/auth/verify")
	session := ""
	if !authPath {
		token, err := a.ensureSession()
		if err != nil {
			return nil, err
		}
		session = token
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	if ctx == nil {
		ctx = context.Background()
		if a != nil && a.ctx != nil {
			ctx = a.ctx
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return nil, err
	}
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	if session != "" {
		req.Header.Set("X-Surface-Session", session)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if retry && !authPath && resp.StatusCode == http.StatusUnauthorized {
		a.drain(resp.Body)
		if _, err := a.refreshSession(); err != nil {
			return nil, err
		}
		return a.doAuth(ctx, method, url, body, false)
	}
	return resp, nil
}

func (a *app) peerRegisterBody(key, address, state, token string) map[string]string {
	body := map[string]string{
		"key":           key,
		"address":       address,
		"state":         state,
		"identity":      key,
		"session_token": token,
	}
	if box := a.mailboxBox(); box != nil {
		if pub := box.Public().String(); pub != "" {
			body["mailbox_key"] = pub
		}
	}
	return body
}

func (a *app) register(state string) error {
	return a.registerAt(state, a.listenAddr.String())
}

func (a *app) registerAt(state, address string) error {
	a.mu.Lock()
	a.presence = state
	a.mu.Unlock()
	if err := a.ensureIdentity(); err != nil {
		return err
	}
	token, err := a.ensureSession()
	if err != nil {
		return err
	}
	key := a.peerKey()
	body, _ := json.Marshal(a.peerRegisterBody(key, address, state, token))
	resp, err := a.do(http.MethodPost, a.base+"/peers", body)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		a.drain(resp.Body)
		token, err = a.refreshSession()
		if err != nil {
			return err
		}
		body, _ = json.Marshal(a.peerRegisterBody(key, address, state, token))
		resp, err = a.do(http.MethodPost, a.base+"/peers", body)
		if err != nil {
			return err
		}
	}
	a.drain(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	a.rememberLabel(a.myKey, key)
	return nil
}

func (a *app) heartbeatOnce() error {
	a.collect()
	a.mu.Lock()
	state := a.presence
	a.mu.Unlock()
	if state == "" {
		state = "available"
	}
	return a.register(state)
}

func (a *app) openBox(ttl time.Duration) error {
	if a == nil || ttl <= 0 {
		return nil
	}
	box, err := mailbox.Open(mailbox.Config{
		Dir:      filepath.Join("surface-mailbox", a.myKey),
		Me:       a.myKey,
		TTL:      ttl,
		Endpoint: a.base,
		Bearer:   a.token,
		Session:  a.sessionToken,
		RefreshSession: func() string {
			token, err := a.refreshSession()
			if err != nil {
				return ""
			}
			return token
		},
		Busy: func(peer string) bool { return a.registry.Owns(peer) },
	})
	if err != nil {
		return err
	}
	a.setMailboxBox(box)
	return nil
}

func (a *app) mailboxBox() *mailbox.Box {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.box
}

func (a *app) setMailboxBox(box *mailbox.Box) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.box = box
	a.mu.Unlock()
}

func (a *app) dispatchMailbox(line string) (bool, error) {
	if a == nil || a.mailboxBox() == nil {
		return false, nil
	}
	verb, rest, ok := parseMailboxVerb(line)
	if !ok {
		return false, nil
	}
	return true, a.handleMailbox(verb, rest)
}

func parseMailboxVerb(line string) (string, []string, bool) {
	parts := strings.Fields(line)
	if len(parts) == 0 {
		return "", nil, false
	}
	switch parts[0] {
	case "pubkey", "hold", "leave":
		return parts[0], parts[1:], true
	default:
		return "", nil, false
	}
}

func (a *app) handleMailbox(verb string, rest []string) error {
	box := a.mailboxBox()
	if box == nil {
		return nil
	}
	switch verb {
	case "pubkey":
		if len(rest) != 0 {
			a.println(mailbox.Class(mailbox.ErrInvalid))
			return nil
		}
		a.println(box.Public().String())
	case "hold":
		if len(rest) != 2 {
			a.println(mailbox.Class(mailbox.ErrInvalid))
			return nil
		}
		if err := box.Hold(rest[0], rest[1]); err != nil {
			a.println(mailbox.Class(err))
			return nil
		}
	case "leave":
		if len(rest) < 2 {
			a.println("leave refused", mailbox.Class(mailbox.ErrInvalid))
			return nil
		}
		a.syncBoxSession()
		_, err := box.Leave(a.ctx, rest[0], strings.Join(rest[1:], " "))
		if err != nil {
			a.println("leave refused", mailbox.Class(err))
			return nil
		}
		a.println("staged")
	}
	return nil
}

func (a *app) syncBoxSession() {
	box := a.mailboxBox()
	if box == nil {
		return
	}
	token, err := a.ensureSession()
	if err != nil {
		return
	}
	box.SetSession(token)
}

func (a *app) collect() {
	box := a.mailboxBox()
	if box == nil {
		return
	}
	a.syncBoxSession()
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	err := box.Collect(ctx, func(d mailbox.Delivered) error {
		a.say("left:", d.From, d.Text)
		return nil
	})
	if err != nil && a.logger != nil {
		a.logger.Warn("mailbox", "op", "collect", "class", mailbox.Class(err))
	}
}

func (a *app) heartbeatLoop() {
	tick := time.NewTicker(a.heartbeat)
	defer tick.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-tick.C:
			if err := a.heartbeatOnce(); err != nil && a.logger != nil {
				a.logger.Warn("heartbeat")
			}
		}
	}
}

func (a *app) lookup(ref string) (*peer, error) {
	key := a.resolvePeer(ref)
	resp, err := a.do(http.MethodGet, a.base+"/peers/"+key, nil)
	if err != nil {
		return nil, err
	}
	defer a.drain(resp.Body)
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("not found")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	var p peer
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		return nil, err
	}
	if err := a.checkPeerPin(ref, presentedKey(&p)); err != nil {
		return nil, err
	}
	return &p, nil
}

func (a *app) pollPending() {
	tick := time.NewTicker(a.pendingPoll)
	defer tick.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-tick.C:
			resp, err := a.do(http.MethodGet, a.base+"/pending?key="+a.peerKey(), nil)
			if err != nil {
				continue
			}
			if resp.StatusCode == http.StatusTooManyRequests {
				a.drain(resp.Body)
				if a.logger != nil {
					a.logger.Warn("too many requests")
				}
				continue
			}
			if resp.StatusCode != http.StatusOK {
				a.drain(resp.Body)
				if a.logger != nil {
					a.logger.Warn("decode pending")
				}
				continue
			}
			var reqs []map[string]any
			err = json.NewDecoder(resp.Body).Decode(&reqs)
			a.drain(resp.Body)
			if err != nil {
				if a.logger != nil {
					a.logger.Warn("decode pending")
				}
				continue
			}
			for _, r := range reqs {
				id, _ := r["request_id"].(string)
				from, _ := r["from_key"].(string)
				ident, _ := r["from_identity"].(string)
				a.considerInvite(id, from, ident)
			}
		}
	}
}

func (a *app) considerInvite(id, from, ident string) {
	if a == nil || id == "" {
		return
	}
	a.mu.Lock()
	if a.seenInvites == nil {
		a.seenInvites = map[string]bool{}
	}
	if a.seenInvites[id] {
		a.mu.Unlock()
		return
	}
	if a.fromKey == nil {
		a.fromKey = map[string]savedCaller{}
	}
	a.fromKey[id] = savedCaller{name: from, identity: ident}
	a.mu.Unlock()
	if ident == "" {
		ident = from
	}
	warning, err := a.observePeerPin(from, ident, id)
	if err != nil {
		a.holdInvite(id, from, ident, warning)
		return
	}
	a.showInvite(id, from)
}

func (a *app) holdInvite(id, from, ident, warning string) {
	a.mu.Lock()
	if a.heldInvites == nil {
		a.heldInvites = map[string]savedCaller{}
	}
	if a.warnedInvite == nil {
		a.warnedInvite = map[string]bool{}
	}
	a.heldInvites[id] = savedCaller{name: from, identity: ident}
	already := a.warnedInvite[id]
	if warning != "" {
		a.warnedInvite[id] = true
	}
	a.mu.Unlock()
	if warning != "" && !already {
		a.warnLoud(warning)
	}
}

func (a *app) showInvite(id, from string) {
	a.mu.Lock()
	if a.seenInvites == nil {
		a.seenInvites = map[string]bool{}
	}
	if a.seenInvites[id] {
		a.mu.Unlock()
		return
	}
	a.seenInvites[id] = true
	delete(a.heldInvites, id)
	delete(a.warnedInvite, id)
	a.mu.Unlock()
	if a.deskCh != nil {
		a.note(note{kind: noteInvite, key: from, id: id})
		return
	}
	fmt.Printf("\n>>> incoming request from %s\n>>> id: %s\n>>> type: accept %s   or   reject %s\n> ", from, id, id, id)
}

func (a *app) resurfaceHeldInvites() {
	if a == nil {
		return
	}
	a.mu.Lock()
	held := make(map[string]savedCaller, len(a.heldInvites))
	for id, caller := range a.heldInvites {
		held[id] = caller
	}
	a.mu.Unlock()
	for id, caller := range held {
		ident := caller.identity
		if ident == "" {
			ident = caller.name
		}
		if _, err := a.observePeerPin(caller.name, ident, id); err != nil {
			continue
		}
		a.showInvite(id, caller.name)
	}
}

func (a *app) postAction(id, action string) error {
	resp, err := a.do(http.MethodPost, a.base+"/requests/"+id+"/"+action, nil)
	if err != nil {
		return err
	}
	defer a.drain(resp.Body)
	if resp.StatusCode == http.StatusTooManyRequests {
		return errors.New("too many requests")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return err
	}
	if action == "accept" && body.Status != "accepted" {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func (a *app) ensureIdentity() error {
	if a == nil || a.identity != nil {
		return nil
	}
	key, err := loadIdentity(os.LookupEnv, a.myKey)
	if err != nil {
		return err
	}
	a.identity = key
	return nil
}

func (a *app) doConnect(ref string) error {
	a.initRegistry()
	if a.registry.AtCapacity() {
		return ErrAtCapacity
	}
	p, err := a.lookup(ref)
	if err != nil {
		return err
	}
	if p.State != "available" {
		return fmt.Errorf("target state %s", p.State)
	}
	target := a.resolvePeer(ref)
	if p.Key != "" {
		target = p.Key
	}

	body, _ := json.Marshal(map[string]string{
		"from_key": a.peerKey(), "to_key": target, "from_address": a.listenAddr.String(),
	})
	resp, err := a.do(http.MethodPost, a.base+"/connect", body)
	if err != nil {
		return err
	}
	defer a.drain(resp.Body)
	if resp.StatusCode == http.StatusTooManyRequests {
		return errors.New("too many requests")
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	var cr connectResp
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return err
	}
	a.println("request created:", cr.RequestID)

	for i := 0; i < 30; i++ {
		time.Sleep(loadAcceptPoll())
		resp, err := a.do(http.MethodGet, a.base+"/requests/"+cr.RequestID, nil)
		if err != nil {
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			a.drain(resp.Body)
			return errors.New("too many requests")
		}
		if resp.StatusCode != http.StatusOK {
			a.drain(resp.Body)
			if a.logger != nil {
				a.logger.Warn("decode request status")
			}
			continue
		}
		var status struct {
			Status     string `json:"status"`
			ToIdentity string `json:"to_identity"`
		}
		err = json.NewDecoder(resp.Body).Decode(&status)
		a.drain(resp.Body)
		if err != nil {
			if a.logger != nil {
				a.logger.Warn("decode request status")
			}
			continue
		}
		if status.Status == "accepted" {
			if err := a.checkPeerPin(ref, status.ToIdentity); err != nil {
				return err
			}
			pub, err := session.ParsePublic(status.ToIdentity)
			if err != nil {
				return err
			}
			if err := a.ensureIdentity(); err != nil {
				return err
			}
			key, err := session.DeriveHandshakeKey(a.identity, pub, cr.RequestID)
			if err != nil {
				return err
			}
			a.saveHandshakeIDs(cr.RequestID, session.PublicText(a.identity.PublicKey()), status.ToIdentity)
			a.say("accepted — dialing", p.Address)
			return a.attempt(true, p.Address, cr.RequestID, a.peerKey(), target, key)
		}
		if status.Status == "rejected" {
			return fmt.Errorf("rejected")
		}
	}
	return fmt.Errorf("timeout waiting for accept")
}

func (a *app) serveWS() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		a.onIncoming(c)
	})
	srv := &http.Server{Addr: a.listenAddr.String(), Handler: mux}
	go func() {
		<-a.ctx.Done()
		if err := srv.Shutdown(context.Background()); err != nil && a.logger != nil {
			a.logger.Error("ws shutdown")
		}
	}()
	if err := a.direct.Serve(srv); err != nil && err != http.ErrServerClosed && a.logger != nil {
		a.logger.Error("ws listen failed")
	}
}

func (a *app) onIncoming(c byteConn) {
	a.initRegistry()
	var admitted bool
	ready := func(sess *session.Session) {
		admitted = true
		id := a.gate.idOf(sess)
		if a.registry != nil && a.registry.Bootstrap(ConvID(id)) {
			if err := a.registry.Migrate(ConvID(id), c, sess); err == nil {
				a.say("\n" + connectedPrompt(false))
				return
			}
		}
		peer := a.callerFor(id)
		if a.beginChat(c, sess, false, hostport.Addr{}, ConvID(id), peer, false, time.Time{}) {
			a.say("\n" + connectedPrompt(false))
			return
		}
		_ = c.Close(websocket.StatusPolicyViolation, "at capacity")
	}
	sess, err := a.gate.take(a.ctx, c, time.Now(), time.Time{}, ready)
	if err != nil || admitted || sess == nil {
		return
	}
	id := a.gate.idOf(sess)
	_ = a.registry.DeliverResume(ConvID(id), c, sess)
}

func (a *app) say(args ...any) {
	if a != nil && a.deskCh != nil {
		a.note(note{kind: noteToast, level: toastInfo, text: lineText(args...)})
		return
	}
	if a == nil || a.out == nil {
		fmt.Println(args...)
		return
	}
	_, _ = fmt.Fprintln(a.out, args...)
}

func (a *app) saveHandshakeIDs(id, callerID, targetID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.handIDs == nil {
		a.handIDs = make(map[string]handshakeBind)
	}
	a.handIDs[id] = handshakeBind{callerID: callerID, targetID: targetID}
}

func (a *app) handshakeIDs(id string) (callerID, targetID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	saved := a.handIDs[id]
	return saved.callerID, saved.targetID
}

func (a *app) callerFor(id string) string {
	return a.callerSnap(id).name
}

func (a *app) peerPublic(id string) string {
	return a.callerSnap(id).identity
}

func (a *app) callerSnap(id string) savedCaller {
	a.mu.Lock()
	saved := a.fromKey[id]
	a.mu.Unlock()
	if saved.name != "" && saved.identity != "" {
		return saved
	}
	resp, err := a.do(http.MethodGet, a.base+"/requests/"+id, nil)
	if err != nil {
		return saved
	}
	defer a.drain(resp.Body)
	var body struct {
		From     string `json:"from_key"`
		Identity string `json:"from_identity"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return saved
	}
	if saved.name == "" {
		saved.name = body.From
	}
	if saved.identity == "" {
		saved.identity = body.Identity
	}
	a.mu.Lock()
	a.fromKey[id] = saved
	a.mu.Unlock()
	return saved
}

func (a *app) beginChat(c byteConn, sess *session.Session, dialer bool, addr hostport.Addr, id ConvID, peer string, bootstrap bool, until time.Time) bool {
	a.initRegistry()
	_, err := a.registry.Attach(AttachReq{
		ID:     id,
		Peer:   peer,
		Sess:   sess,
		Conn:   c,
		Dialer: dialer,
		Addr:   addr,
		Secure: a.directSecure,
		Roots:  a.directRoots,
	})
	if err != nil {
		return false
	}
	if bootstrap {
		a.registry.MarkBootstrap(id, until)
	}
	a.markPhase(phaseChat)
	a.refreshLimitWarning()
	return true
}

func (a *app) initRegistry() {
	if a.registry != nil {
		return
	}
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	max := a.maxChats
	if max < 1 {
		max = 4
	}
	a.registry = NewRegistry(ctx, max, a.resumeWindow)
	a.gate.until = a.registry.ResumeUntil
	a.gate.bootstrapOK = func(id string) bool {
		return a.registry != nil && a.registry.bootstrapOpen(ConvID(id))
	}
}

func (a *app) pumpEvents() {
	if a.registry == nil {
		return
	}
	for {
		select {
		case <-a.ctx.Done():
			return
		case ev, ok := <-a.registry.Events():
			if !ok {
				return
			}
			a.handleConvEvent(ev)
		}
	}
}

func (a *app) handleConvEvent(ev ConvEvent) {
	switch ev.Kind {
	case EvPeerLine:
		if a.deskCh != nil {
			a.note(note{kind: notePeer, text: ev.Text, id: string(ev.ID), key: ev.Peer})
		} else {
			fmt.Printf("peer: %s\n> ", ev.Text)
		}
	case EvSelfLine:
		if a.deskCh != nil {
			a.note(note{kind: noteSelf, text: ev.Text, id: string(ev.ID), key: ev.Peer})
		}
	case EvEnded:
		a.refreshLimitWarning()
		if ev.Text == "quit" {
			a.println("left chat")
		} else {
			a.println("\nchat ended")
		}
		if a.registry.Len() == 0 {
			a.markPhase(phaseLobby)
		} else {
			a.markPhase(phaseChat)
		}
	}
}

func (a *app) requestReadable(id string) bool {
	resp, err := a.do(http.MethodGet, a.base+"/requests/"+id, nil)
	if err != nil {
		return false
	}
	defer a.drain(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var status struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		return false
	}
	return status.Status == "accepted"
}
