package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"log/slog"

	"github.com/Aryagorjipour/surface/internal/hostport"
	"github.com/Aryagorjipour/surface/internal/shared"
	"github.com/Aryagorjipour/surface/internal/transportadapters"
	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/Aryagorjipour/surface/pkg/conv"
	"github.com/Aryagorjipour/surface/pkg/mailboxclient"
	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/coder/websocket"
	"github.com/mattn/go-isatty"
	"go.opentelemetry.io/otel"
)

type peer struct {
	Key      string `json:"key"`
	Address  string `json:"address"`
	State    string `json:"state"`
	Identity string `json:"identity"`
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
	base          string
	myKey         string
	listenAddr    hostport.Addr
	token         string
	heartbeat     time.Duration
	resumeWindow  time.Duration
	pendingPoll   time.Duration
	logger        *slog.Logger
	ctx           context.Context
	cancel        context.CancelFunc
	identity      *ecdh.PrivateKey
	sessionID     *session.Identity
	prekeys       *session.PreKeyStore
	prekeyRoot    string
	offlineMu     sync.Mutex
	offline       map[string]*offlineSession
	offlineLoaded bool
	allowClassic  bool
	direct        shared.CertPair
	directSecure  bool
	directRoots   *x509.CertPool

	mu                sync.Mutex
	presence          string
	fromKey           map[string]savedCaller
	handIDs           map[string]handshakeBind
	gate              *Gate
	registry          *Registry
	node              *conv.Node
	attemptBudget     time.Duration
	dialTimeout       time.Duration
	acceptPoll        time.Duration
	maxChats          int
	maxNamed          bool
	limitsRoot        string
	savedPresent      bool
	savedLimit        int
	savedVersion      int
	auditRows         []auditEntry
	auditShow         int
	limitWarn         string
	limitLevel        toastLevel
	limitToast        string
	limitToasts       []string
	punchAddr         string
	relayAddr         string
	stunURL           string
	relayUser         string
	relayPass         string
	relayOnly         bool
	out               io.Writer
	deskCh            chan tea.Msg
	box               *mailboxclient.Box
	client            *connectorclient.Client
	clientBase        string
	labels            map[string]string
	sessionToken      string
	collectRefused    map[string]struct{}
	collectRefusedIDs []string
	pinsRoot          string
	channelsRoot      string
	pinsLoaded        bool
	pinnedKeys        map[string]struct{}
	pinRedirects      map[string]string
	pendingPins       map[string]pendingPin
	verifiedPins      map[string]verifiedPin
	knownV3           map[string]struct{}
	livePQOnly        bool
	liveNotes         []string
	seenInvites       map[string]bool
	heldInvites       map[string]savedCaller
	warnedInvite      map[string]bool
	refuseUnknown     bool
	allowedNetworks   map[string]struct{}
	identityMismatch  bool
	connectorOK       bool
	channelMu         sync.Mutex
	channelLocks      map[string]*sync.Mutex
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
	if len(args) > 0 && args[0] == "channel" {
		return runChannelCLI(args[1:], lookup, logger)
	}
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
	identity, sessionID, err := loadSessionIdentity(lookup, cfg.rest[1])
	if err != nil {
		return err
	}
	allowClassic, err := classicFallbackEnabled(lookup)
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
	if err := shared.RequireTraceEndpoint(endpoint); err != nil {
		return err
	}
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
		base:            strings.TrimRight(cfg.rest[0], "/"),
		myKey:           cfg.rest[1],
		listenAddr:      listenAddr,
		token:           token,
		heartbeat:       cfg.heartbeat,
		resumeWindow:    cfg.resume,
		pendingPoll:     cfg.pending,
		logger:          logger,
		ctx:             ctx,
		cancel:          cancel,
		presence:        "available",
		identity:        identity,
		sessionID:       sessionID,
		offline:         map[string]*offlineSession{},
		allowClassic:    allowClassic,
		livePQOnly:      cfg.livePQOnly,
		direct:          cfg.direct,
		directSecure:    cfg.direct.Cert != "",
		directRoots:     roots,
		fromKey:         map[string]savedCaller{},
		punchAddr:       cfg.punch,
		relayAddr:       cfg.relay,
		stunURL:         cfg.stun,
		relayUser:       cfg.relayUser,
		relayPass:       cfg.relayPass,
		maxChats:        cfg.maxChats,
		maxNamed:        cfg.maxNamed,
		refuseUnknown:   cfg.refuseUnknown,
		allowedNetworks: cfg.allowedNetworks,
	}
	a.initRegistry()
	a.loadSavedLimit()
	if err := a.loadPins(); err != nil {
		return err
	}
	if err := a.openBox(cfg.mailbox); err != nil {
		return err
	}
	go a.pumpEvents()
	go a.serveWS()
	if err := a.register("available"); err != nil {
		return err
	}
	a.setConnectorOK(true)
	if err := a.publishLocalPreKeys(); err != nil && logger != nil {
		logger.Warn("prekeys", "err", err)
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

	fmt.Println("commands: lookup <key> | connect <key> | accept <id> | reject <id> | fingerprint [key] | safety <key> | verify <key> | unverify <key> | start <key> <text> | label <name> <key> | trust <name> | channel ... | quit")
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
		if a.sendBlockedForPeer(focused.Peer()) {
			pending, _ := a.pendingForPeer(focused.Peer())
			return a.refuseBlockedSend(blockedDisplayNames(deskSnapshot{labels: a.labels}, []pendingPin{pending}))
		}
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
	case "quit", "exit", "lookup", "connect", "accept", "reject", "fingerprint", "safety", "verify", "unverify", "start", "label", "trust", "channel", "help":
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
			a.println(a.displayStatusLine(line))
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
		text := a.lookupLine(p)
		if a.deskCh != nil {
			a.note(note{kind: noteLookup, key: p.Key, state: p.State, address: p.Address, text: text})
		} else {
			fmt.Println(sanitizeDisplay(text))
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
	case "safety":
		if len(rest) != 1 {
			a.println("usage: safety <key>")
			return nil
		}
		a.showSafety(rest[0])
	case "verify":
		if len(rest) != 1 {
			a.println("usage: verify <key>")
			return nil
		}
		if err := a.markSafetyVerified(rest[0]); err != nil {
			a.println("verify error:", err)
			return nil
		}
		a.println("verified", rest[0])
	case "unverify":
		if len(rest) != 1 {
			a.println("usage: unverify <key>")
			return nil
		}
		if err := a.clearSafetyVerified(rest[0]); err != nil {
			a.println("unverify error:", err)
			return nil
		}
		a.println("unverified", rest[0])
	case "start":
		if len(rest) < 2 {
			a.println("usage: start <key> <text>")
			return nil
		}
		if err := a.startOffline(rest[0], strings.Join(rest[1:], " ")); err != nil {
			if err != errKeyChanged {
				a.println("start error:", err)
			}
		}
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
		if a.deskCh != nil {
			a.println("accepted new key for " + a.displayPeer(a.resolvePeer(rest[0])) + "; unverified")
		}
		a.println("trusted", rest[0])
	case "help":
		if a.deskCh != nil {
			a.note(note{kind: noteHelp})
			return nil
		}
		fmt.Println(cliHelpText(detectASCII()))
		return nil
	case "channel":
		return a.handleChannel(rest)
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

func (a *app) setConnectorOK(ok bool) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.connectorOK = ok
	a.mu.Unlock()
}

func (a *app) withChannelLock(id string, fn func() error) error {
	if a == nil {
		return fn()
	}
	if id == "" {
		a.channelMu.Lock()
		defer a.channelMu.Unlock()
		return fn()
	}
	a.channelMu.Lock()
	if a.channelLocks == nil {
		a.channelLocks = map[string]*sync.Mutex{}
	}
	lock := a.channelLocks[id]
	if lock == nil {
		lock = &sync.Mutex{}
		a.channelLocks[id] = lock
	}
	a.channelMu.Unlock()
	lock.Lock()
	defer lock.Unlock()
	return fn()
}

func (a *app) register(state string) error {
	return a.registerAt(state, a.listenAddr.String())
}

func (a *app) registerAt(state, address string) error {
	a.mu.Lock()
	a.presence = state
	a.mu.Unlock()
	c, err := a.connector()
	if err != nil {
		return err
	}
	if err := c.Register(a.requestCtx(), address, state); err != nil {
		return mapClientErr(err)
	}
	a.rememberLabel(a.myKey, a.peerKey())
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
	box, err := mailboxclient.Open(mailboxclient.Config{
		Dir:  filepath.Join("surface-mailbox", a.myKey),
		Me:   a.myKey,
		TTL:  ttl,
		Busy: func(peer string) bool { return a.registry.Owns(peer) },
	})
	if err != nil {
		return err
	}
	a.setMailboxBox(box)
	c, err := a.connector()
	if err != nil {
		return err
	}
	c.SetMailbox(box)
	box.SetRemote(c.MailboxRemote(box.Public().String()))
	return nil
}

func (a *app) mailboxBox() *mailboxclient.Box {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.box
}

func (a *app) setMailboxBox(box *mailboxclient.Box) {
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
			a.println(mailboxclient.Class(mailboxclient.ErrInvalid))
			return nil
		}
		a.println(box.Public().String())
	case "hold":
		if len(rest) != 2 {
			a.println(mailboxclient.Class(mailboxclient.ErrInvalid))
			return nil
		}
		if err := box.Hold(rest[0], rest[1]); err != nil {
			a.println(mailboxclient.Class(err))
			return nil
		}
	case "leave":
		if len(rest) < 2 {
			a.println("leave refused", mailboxclient.Class(mailboxclient.ErrInvalid))
			return nil
		}
		if blocked, pending := a.pendingForLeave(rest[0]); blocked {
			_ = a.refuseBlockedSend(blockedDisplayNames(deskSnapshot{labels: a.labels}, []pendingPin{pending}))
			return errKeyChanged
		}
		a.syncBoxSession()
		_, err := box.Leave(a.ctx, rest[0], strings.Join(rest[1:], " "))
		if err != nil {
			a.println("leave refused", mailboxclient.Class(err))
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
	var exp time.Time
	if c, cerr := a.connector(); cerr == nil {
		exp = c.SessionExpiry()
	}
	box.SetSession(token, exp)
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
	var envelopes []mailboxclient.Delivered
	err := box.Collect(ctx, func(d mailboxclient.Delivered) error {
		text, hybrid, openErr := a.openMailboxPayload(d.Text)
		if openErr != nil {
			return nil
		}
		if _, isSession, decErr := mailboxclient.DecodeSessionLine(text); decErr != nil {
			return nil
		} else if isSession {
			d.Text = text
			envelopes = append(envelopes, d)
			return nil
		}
		if hybrid {
			return nil
		}
		a.say("left:", d.From, d.Text)
		return nil
	})
	a.openOfflineEnvelopes(envelopes)
	if err != nil {
		class := mailboxclient.Class(err)
		if class == "unauth" {
			for _, id := range box.LastUnauth() {
				if a.noteCollectRefused(id.String()) {
					a.println("collect refused", class)
				}
			}
		} else {
			a.println("collect refused", class)
		}
		if a.logger != nil {
			a.logger.Warn("mailbox", "op", "collect", "class", class)
		}
	}
}

const maxCollectRefused = 4096

func (a *app) noteCollectRefused(id string) bool {
	if a == nil || id == "" {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.collectRefused == nil {
		a.collectRefused = make(map[string]struct{})
	}
	if _, seen := a.collectRefused[id]; seen {
		return false
	}
	if len(a.collectRefusedIDs) >= maxCollectRefused {
		oldest := a.collectRefusedIDs[0]
		a.collectRefusedIDs = a.collectRefusedIDs[1:]
		delete(a.collectRefused, oldest)
	}
	a.collectRefused[id] = struct{}{}
	a.collectRefusedIDs = append(a.collectRefusedIDs, id)
	return true
}

func (a *app) heartbeatLoop() {
	tick := time.NewTicker(a.heartbeat)
	defer tick.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-tick.C:
			if err := a.heartbeatOnce(); err != nil {
				a.setConnectorOK(false)
				if a.logger != nil {
					a.logger.Warn("heartbeat")
				}
				continue
			}
			a.setConnectorOK(true)
		}
	}
}

func (a *app) lookup(ref string) (*peer, error) {
	key := a.resolvePeer(ref)
	lookupKey := key
	remote, remoteErr := connectorclient.ParseRemoteAddr(ref)
	if remoteErr == nil {
		lookupKey = remote.Address()
		key = remote.PubKey
	}
	c, err := a.connector()
	if err != nil {
		return nil, err
	}
	got, err := c.Lookup(a.requestCtx(), lookupKey)
	if err != nil {
		if errors.Is(err, connectorclient.ErrIdentityMismatch) {
			a.markIdentityMismatch()
			a.warnLoud(remoteIdentityWarning(ref, key, ""))
		}
		return nil, mapClientErr(err)
	}
	p := peerFromClient(got)
	if remoteErr == nil && presentedKey(p) != remote.PubKey {
		a.markIdentityMismatch()
		a.warnLoud(remoteIdentityWarning(ref, remote.PubKey, presentedKey(p)))
		return nil, connectorclient.ErrIdentityMismatch
	}
	pin := ref
	if remoteErr == nil {
		pin = remote.PubKey
	}
	if err := a.checkPeerPin(pin, presentedKey(p)); err != nil {
		return nil, err
	}
	return p, nil
}

func (a *app) markIdentityMismatch() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.identityMismatch = true
	a.mu.Unlock()
}

func remoteIdentityWarning(ref, want, got string) string {
	wantPrint, err := fingerprintOf(want)
	if err != nil {
		wantPrint = want
	}
	gotPrint, err := fingerprintOf(got)
	if err != nil {
		gotPrint = got
	}
	return strings.Join([]string{
		"WARNING: remote connector returned a different identity key for " + ref,
		"address fingerprint:",
		wantPrint,
		"presented fingerprint:",
		gotPrint,
		"the lookup was refused",
	}, "\n")
}

func (a *app) pollPending() {
	tick := time.NewTicker(a.pendingPoll)
	defer tick.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-tick.C:
			c, err := a.connector()
			if err != nil {
				continue
			}
			reqs, err := c.Pending(a.requestCtx(), a.peerKey())
			if err != nil {
				if errors.Is(err, connectorclient.ErrRateLimited) {
					if a.logger != nil {
						a.logger.Warn("too many requests")
					}
					continue
				}
				if a.logger != nil {
					a.logger.Warn("decode pending")
				}
				continue
			}
			for _, r := range reqs {
				a.considerInvite(r.RequestID, r.FromKey, r.FromIdentity, r.FromOrigin)
			}
		}
	}
}

func (a *app) considerInvite(id, from, ident, origin string) {
	if a == nil || id == "" {
		return
	}
	if origin != "" && a.refuseUnknownNetwork(origin) {
		_ = a.postAction(id, "reject")
		a.println("refused request from unknown network", origin)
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
	fmt.Printf("\n>>> incoming request from %s\n>>> id: %s\n>>> type: accept %s   or   reject %s\n> ", sanitizeDisplay(a.displayPeer(from)), id, id, id)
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
	c, err := a.connector()
	if err != nil {
		return err
	}
	switch action {
	case "accept":
		err = c.Accept(a.requestCtx(), id)
	case "reject":
		err = c.Reject(a.requestCtx(), id)
	default:
		return fmt.Errorf("status %d", 400)
	}
	return mapClientErr(err)
}

func (a *app) ensureIdentity() error {
	if a == nil || a.identity != nil {
		return nil
	}
	key, sessionID, err := loadSessionIdentity(os.LookupEnv, a.myKey)
	if err != nil {
		return err
	}
	a.identity = key
	a.sessionID = sessionID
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
	if remote, err := connectorclient.ParseRemoteAddr(ref); err == nil {
		target = remote.Address()
	} else if p.Key != "" {
		target = p.Key
	}

	c, err := a.connector()
	if err != nil {
		return err
	}
	cr, err := c.Connect(a.requestCtx(), a.peerKey(), target, a.listenAddr.String())
	if err != nil {
		return mapClientErr(err)
	}
	a.println("request created:", cr.RequestID, a.displayPeer(presentedKey(p)))

	for i := 0; i < 30; i++ {
		time.Sleep(a.loadAcceptPoll())
		status, err := c.GetRequest(a.requestCtx(), cr.RequestID)
		if err != nil {
			if errors.Is(err, connectorclient.ErrRateLimited) {
				return errors.New("too many requests")
			}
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
			peerKey := target
			if remote, err := connectorclient.ParseRemoteAddr(target); err == nil {
				peerKey = remote.PubKey
			} else if p.Key != "" {
				peerKey = p.Key
			}
			return a.attempt(true, p.Address, cr.RequestID, a.peerKey(), peerKey, key)
		}
		if status.Status == "rejected" {
			return fmt.Errorf("rejected")
		}
	}
	return fmt.Errorf("timeout waiting for accept")
}

const (
	wsReadHeaderTimeout = 5 * time.Second
	wsIdleTimeout       = 60 * time.Second
	wsHandshakeBudget   = 15 * time.Second
)

var testWSHandshakeBudget atomic.Int64

func handshakeBudget() time.Duration {
	if n := testWSHandshakeBudget.Load(); n > 0 {
		return time.Duration(n)
	}
	return wsHandshakeBudget
}

type hijackDeadlines struct {
	http.ResponseWriter
	conn net.Conn
}

func (w *hijackDeadlines) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response does not support hijack")
	}
	conn, rw, err := hj.Hijack()
	if err == nil {
		w.conn = conn
	}
	return conn, rw, err
}

func (a *app) serveWS() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hw := &hijackDeadlines{ResponseWriter: w}
		c, err := websocket.Accept(hw, r, nil)
		if err != nil {
			return
		}
		if hw.conn != nil {
			_ = hw.conn.SetDeadline(time.Time{})
		}
		a.onIncoming(wrapWS(c))
	})
	srv := &http.Server{
		Addr:              a.listenAddr.String(),
		Handler:           mux,
		ReadHeaderTimeout: wsReadHeaderTimeout,
		IdleTimeout:       wsIdleTimeout,
	}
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

func (a *app) onIncoming(c transport.Transport) {
	a.initRegistry()
	var admitted bool
	ready := func(sess *session.Session) {
		admitted = true
		id := a.gate.IDOf(sess)
		if a.registry != nil && a.registry.Bootstrap(ConvID(id)) {
			if err := a.registry.Migrate(ConvID(id), c, sess); err == nil {
				a.say("\n" + connectedPrompt(false))
				return
			}
		}
		peer := a.callerFor(id)
		if a.beginChat(c, sess, false, "", ConvID(id), peer, false, time.Time{}) {
			a.say("\n" + connectedPrompt(false))
			return
		}
		_ = c.Close()
	}
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	// Take waits only on the peer's handshake or resume frames. Accept already
	// happened on the connector request, so this budget never covers a local prompt.
	// hsCtx is used only for those handshake reads and writes. The session,
	// ready, beginChat, Migrate, and resume all run on the conversation context.
	hsCtx, cancel := context.WithTimeout(ctx, handshakeBudget())
	defer cancel()
	sess, err := a.gate.Take(hsCtx, c, time.Now(), time.Time{}, ready)
	if err != nil {
		_ = c.Close()
		return
	}
	if admitted || sess == nil {
		return
	}
	id := a.gate.IDOf(sess)
	a.dropQueuedSendsIfBlocked(ConvID(id))
	_ = a.registry.DeliverResume(ConvID(id), c, sess)
}

func (a *app) say(args ...any) {
	if a != nil && a.deskCh != nil {
		a.note(note{kind: noteToast, level: toastInfo, text: lineText(args...)})
		return
	}
	if a == nil || a.out == nil {
		fmt.Println(sanitizeArgs(args)...)
		return
	}
	_, _ = fmt.Fprintln(a.out, sanitizeArgs(args)...)
}

func liveHandshakeNotice(text string) bool {
	text = strings.TrimSpace(text)
	if text == "" {
		return false
	}
	return text == session.ClassicalFallbackNotice ||
		text == session.V3HandshakeWarning ||
		strings.Contains(text, session.StrictPQOnlyReason) ||
		strings.Contains(text, session.KnownV3Reason)
}

func (a *app) sayLive(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	if !liveHandshakeNotice(text) {
		a.say(text)
		return
	}
	if a != nil {
		a.mu.Lock()
		a.liveNotes = append(a.liveNotes, text)
		a.mu.Unlock()
	}
	if a != nil && a.deskCh != nil {
		a.note(snapshotMsg(a.captureDeskSnapshot()))
		return
	}
	a.say(text)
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
	c, err := a.connector()
	if err != nil {
		return saved
	}
	req, err := c.GetRequest(a.requestCtx(), id)
	if err != nil {
		return saved
	}
	if saved.name == "" {
		saved.name = req.FromKey
	}
	if saved.identity == "" {
		saved.identity = req.FromIdentity
	}
	a.mu.Lock()
	a.fromKey[id] = saved
	a.mu.Unlock()
	return saved
}

func (a *app) beginChat(c transport.Transport, sess *session.Session, dialer bool, addr string, id ConvID, peer string, bootstrap bool, until time.Time) bool {
	a.initRegistry()
	_, err := a.registry.Attach(AttachReq{
		ID:     id,
		Peer:   peer,
		Sess:   sess,
		Conn:   c,
		Dialer: dialer,
		Addr:   addr,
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
	if a.node != nil {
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
	a.node = conv.New(conv.Config{
		Parent:         ctx,
		MaxChats:       max,
		ResumeWindow:   a.resumeWindow,
		AttemptBudget:  a.loadAttemptBudget(),
		DialTimeout:    a.loadDialTimeout(),
		AcceptPoll:     a.loadAcceptPoll(),
		TracerProvider: otel.GetTracerProvider(),
		Direct:         &transportadapters.Direct{Secure: a.directSecure, Roots: a.directRoots},
		ICE:            &iceDialer{app: a},
		Identity:       a.identity,
		RelayAddr:      a.relayAddr,
		HandshakeIDs:   a.handshakeIDs,
		LivePQOnly:     a.livePQOnly,
		KnownV3:        a.peerKnownV3,
		RecordV3:       a.recordPeerV3,
		CallerFor:      a.callerFor,
		Readable:       a.requestReadable,
		LookupAddr:     a.lookupAddr,
		Say:            func(text string) { a.sayLive(text) },
		BeginChat:      a.beginChat,
		OnAttemptEnd: func() {
			a.refreshLimitWarning()
			if a.registry == nil || a.registry.Len() == 0 {
				a.markPhase(phaseLobby)
			}
		},
	})
	a.syncNode()
	a.registry = a.node.Registry()
	a.gate = a.node.Gate()
}

func (a *app) syncNode() {
	if a == nil || a.node == nil {
		return
	}
	if c, err := a.connector(); err == nil {
		a.node.SetConnector(c)
	}
	if a.identity != nil {
		a.node.SetIdentity(a.identity)
	}
	a.node.SetICE(&iceDialer{app: a})
}

func (a *app) lookupAddr(key string) string {
	peer, err := a.lookup(key)
	if err != nil || peer == nil {
		return ""
	}
	return peer.Address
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
			fmt.Printf("peer: %s\n> ", sanitizeDisplay(ev.Text))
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
	c, err := a.connector()
	if err != nil {
		return false
	}
	req, err := c.GetRequest(a.requestCtx(), id)
	if err != nil {
		return false
	}
	return req.Status == "accepted"
}
