package connector

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Aryagorjipour/surface/internal/netguard"
	"github.com/Aryagorjipour/surface/pkg/connectorclient"
)

const (
	fedVersion          = "1"
	fedSkew             = 60 * time.Second
	fedDisabledPhrase   = "federation is disabled"
	fedVersionPhrase    = "federation version mismatch"
	fedHeaderVersion    = "X-Surface-Fed-Version"
	fedHeaderOrigin     = "X-Surface-Fed-Origin"
	fedHeaderKey        = "X-Surface-Fed-Key"
	fedHeaderTimestamp  = "X-Surface-Fed-Timestamp"
	fedHeaderSig        = "X-Surface-Fed-Sig"
	fedDefaultAllow     = 60
	fedKeyFileName      = "federation.key"
	fedHTTPTimeout      = 5 * time.Second
	fedBodyLimitDefault = 32 << 10
)

// FederationConfig is the operator federation setting.
// Federation stays off unless Enabled is true.
type FederationConfig struct {
	Enabled      bool
	Origin       string
	Key          ed25519.PrivateKey
	Allow        []fedAllow
	Block        []string
	HTTP         *http.Client
	Limits       *FedLimits
	AllowPrivate bool
}

type fedAllow struct {
	origin string
	pin    string
}

type fedService struct {
	origin string
	key    ed25519.PrivateKey
	pub    string
	allow  []fedAllow
	block  []string
	http   *http.Client
	limits *FedLimits
}

// FedLimits counts federated requests separately from local traffic.
type FedLimits struct {
	originAllow int
	identAllow  int
	sourceAllow int
	now         func() time.Time
	origins     map[string][]time.Time
	idents      map[string][]time.Time
	sources     map[string][]time.Time
	lastSweep   time.Time
	mu          sync.Mutex
}

// NewFedLimits returns a federation limiter. Zero values use 60 and 60.
func NewFedLimits(originAllow, identAllow int) *FedLimits {
	if originAllow <= 0 {
		originAllow = fedDefaultAllow
	}
	if identAllow <= 0 {
		identAllow = fedDefaultAllow
	}
	return &FedLimits{
		originAllow: originAllow,
		identAllow:  identAllow,
		sourceAllow: fedDefaultAllow,
		now:         time.Now,
		origins:     make(map[string][]time.Time),
		idents:      make(map[string][]time.Time),
		sources:     make(map[string][]time.Time),
	}
}

// SetSourceAllow sets the per-source federation cap. Zero keeps the default.
func (l *FedLimits) SetSourceAllow(n int) {
	if l == nil {
		return
	}
	if n <= 0 {
		n = fedDefaultAllow
	}
	l.mu.Lock()
	l.sourceAllow = n
	l.mu.Unlock()
}

// AllowSource reports whether this source host may proceed.
// A refused call does not occupy a slot. The map holds at most
// maxLimitEntries ids, drops idle ids after the window, and when
// full evicts the oldest id that is not currently at or over its
// allowance. If every entry is at or over allowance, the new id
// is refused.
func (l *FedLimits) AllowSource(host string) bool {
	if l == nil {
		return true
	}
	host = sourceBucket(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	l.maybeSweepSourcesLocked(now)
	kept := sweep(l.sources[host], now)
	allow := l.sourceAllow
	if allow <= 0 {
		allow = fedDefaultAllow
	}
	if len(kept) >= allow {
		storeStamps(l.sources, host, kept)
		return false
	}
	if l.sources == nil {
		l.sources = make(map[string][]time.Time)
	}
	if !admitLimitID(l.sources, host, now, allow) {
		return false
	}
	l.sources[host] = append(kept, now)
	return true
}

func (l *FedLimits) maybeSweepSourcesLocked(now time.Time) {
	if !l.lastSweep.IsZero() && !now.Before(l.lastSweep) && now.Sub(l.lastSweep) < sweepEvery {
		return
	}
	l.lastSweep = now
	sweepIdle(l.sources, now)
}

func (l *FedLimits) clock() time.Time {
	if l == nil || l.now == nil {
		return time.Now()
	}
	return l.now()
}

// Allow reports whether this origin and remote identity may proceed.
func (l *FedLimits) Allow(origin, ident string) bool {
	if l == nil {
		return true
	}
	if origin == "" {
		origin = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	keptOrigin := sweep(l.origins[origin], now)
	if len(keptOrigin) >= l.originAllow {
		storeStamps(l.origins, origin, keptOrigin)
		return false
	}
	if ident != "" {
		keptIdent := sweep(l.idents[ident], now)
		if len(keptIdent) >= l.identAllow {
			storeStamps(l.idents, ident, keptIdent)
			storeStamps(l.origins, origin, keptOrigin)
			return false
		}
		l.idents[ident] = append(keptIdent, now)
	}
	l.origins[origin] = append(keptOrigin, now)
	return true
}

// SetFederation installs federation. A disabled config leaves the routes
// mounted and returns a clear error.
func (h *Handlers) SetFederation(cfg FederationConfig) {
	if h == nil {
		return
	}
	if !cfg.Enabled {
		h.federation = nil
		return
	}
	origin, err := connectorclient.NormalizeOrigin(cfg.Origin)
	if err != nil || len(cfg.Key) != ed25519.PrivateKeySize {
		h.federation = nil
		return
	}
	httpClient := fedHTTPClient(cfg.HTTP, cfg.AllowPrivate)
	limits := cfg.Limits
	if limits == nil {
		limits = NewFedLimits(fedDefaultAllow, fedDefaultAllow)
	}
	pub := cfg.Key.Public().(ed25519.PublicKey)
	h.federation = &fedService{
		origin: origin,
		key:    append(ed25519.PrivateKey(nil), cfg.Key...),
		pub:    base64.RawURLEncoding.EncodeToString(pub),
		allow:  append([]fedAllow(nil), cfg.Allow...),
		block:  append([]string(nil), cfg.Block...),
		http:   httpClient,
		limits: limits,
	}
}

func (h *Handlers) fed() *fedService {
	if h == nil {
		return nil
	}
	return h.federation
}

func fedPublicText(key ed25519.PrivateKey) string {
	if len(key) != ed25519.PrivateKeySize {
		return ""
	}
	pub := key.Public().(ed25519.PublicKey)
	return base64.RawURLEncoding.EncodeToString(pub)
}

func parseFedKey(raw string) (ed25519.PrivateKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("SURFACE_FEDERATION_KEY")
	}
	decoded, err := decodeFedKeyBytes(raw)
	if err != nil {
		return nil, fmt.Errorf("SURFACE_FEDERATION_KEY must be base64 of 32 or 64 bytes")
	}
	switch len(decoded) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(decoded), nil
	default:
		return nil, fmt.Errorf("SURFACE_FEDERATION_KEY must be base64 of 32 or 64 bytes")
	}
}

func decodeFedKeyBytes(raw string) ([]byte, error) {
	if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil {
		return decoded, nil
	}
	if decoded, err := base64.RawURLEncoding.DecodeString(raw); err == nil {
		return decoded, nil
	}
	return nil, fmt.Errorf("decode")
}

func fedSign(key ed25519.PrivateKey, version, method, path, timestamp string, body []byte) string {
	sum := sha256.Sum256(body)
	msg := fedCanonical(version, method, path, timestamp, hex.EncodeToString(sum[:]))
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(msg)))
}

func fedCanonical(version, method, path, timestamp, bodyHash string) string {
	return strings.Join([]string{version, method, path, timestamp, bodyHash}, "\n")
}

func fedVerify(pub ed25519.PublicKey, version, method, path, timestamp, sig string, body []byte) bool {
	raw, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return false
	}
	sum := sha256.Sum256(body)
	msg := fedCanonical(version, method, path, timestamp, hex.EncodeToString(sum[:]))
	return ed25519.Verify(pub, []byte(msg), raw)
}

func parseFedAllow(raw string) ([]fedAllow, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []fedAllow
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		origin, pin, pinned := strings.Cut(part, "=")
		normalized, err := connectorclient.NormalizeOrigin(origin)
		if err != nil {
			return nil, fmt.Errorf("SURFACE_FEDERATION_ALLOW")
		}
		item := fedAllow{origin: normalized}
		if pinned {
			pin = strings.TrimSpace(pin)
			if pin == "" || !validFedPub(pin) {
				return nil, fmt.Errorf("SURFACE_FEDERATION_ALLOW")
			}
			item.pin = pin
		}
		out = append(out, item)
	}
	return out, nil
}

func parseFedBlock(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		normalized, err := connectorclient.NormalizeOrigin(part)
		if err != nil {
			return nil, fmt.Errorf("SURFACE_FEDERATION_BLOCK")
		}
		out = append(out, normalized)
	}
	return out, nil
}

func validFedPub(text string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(text)
	return err == nil && len(raw) == ed25519.PublicKeySize && base64.RawURLEncoding.EncodeToString(raw) == text
}

var errFedPrivate = errors.New("federation address refused")

func fedHTTPClient(base *http.Client, allowPrivate bool) *http.Client {
	if base == nil {
		base = &http.Client{Timeout: fedHTTPTimeout}
	}
	clone := *base
	clone.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if clone.Timeout == 0 {
		clone.Timeout = fedHTTPTimeout
	}
	clone.Transport = fedTransport(clone.Transport, allowPrivate)
	return &clone
}

func fedTransport(base http.RoundTripper, allowPrivate bool) http.RoundTripper {
	var transport *http.Transport
	switch t := base.(type) {
	case nil:
		transport = http.DefaultTransport.(*http.Transport).Clone()
	case *http.Transport:
		transport = t.Clone()
	default:
		transport = http.DefaultTransport.(*http.Transport).Clone()
	}
	transport.Proxy = nil
	transport.DialContext = (&net.Dialer{
		Timeout: fedHTTPTimeout,
		Control: fedDialControl(allowPrivate),
	}).DialContext
	return transport
}

func fedDialControl(allowPrivate bool) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return errFedPrivate
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return errFedPrivate
		}
		if !allowPrivate && !netguard.Allowed(ip) {
			return errFedPrivate
		}
		return nil
	}
}

func fedCanonicalOrigin(origin string) string {
	normalized, err := connectorclient.NormalizeOrigin(origin)
	if err != nil {
		return ""
	}
	u, err := url.Parse(normalized)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func (f *fedService) blocked(origin string) bool {
	if f == nil {
		return true
	}
	want := fedCanonicalOrigin(origin)
	if want == "" {
		return true
	}
	for _, item := range f.block {
		if fedCanonicalOrigin(item) == want {
			return true
		}
	}
	return false
}

func (f *fedService) allowedOrigin(origin string) bool {
	if f == nil || f.blocked(origin) {
		return false
	}
	want := fedCanonicalOrigin(origin)
	if want == "" {
		return false
	}
	if len(f.allow) == 0 {
		return true
	}
	for _, item := range f.allow {
		if fedCanonicalOrigin(item.origin) == want {
			return true
		}
	}
	return false
}

func (f *fedService) allowed(origin, pub string) bool {
	if !f.allowedOrigin(origin) {
		return false
	}
	if len(f.allow) == 0 {
		return true
	}
	want := fedCanonicalOrigin(origin)
	for _, item := range f.allow {
		if fedCanonicalOrigin(item.origin) != want {
			continue
		}
		if item.pin != "" && item.pin != pub {
			return false
		}
		return true
	}
	return false
}

func fedRequestPath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	path := r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		path += "?" + r.URL.RawQuery
	}
	return path
}

func parseFedTimestamp(raw string, now time.Time) bool {
	sec, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return false
	}
	ts := time.Unix(sec, 0)
	delta := now.Sub(ts)
	if delta < 0 {
		delta = -delta
	}
	return delta <= fedSkew
}

func fedDataDir(tursoURL string) string {
	tursoURL = strings.TrimSpace(tursoURL)
	if strings.HasPrefix(tursoURL, "file:") {
		path := strings.TrimPrefix(tursoURL, "file:")
		if path != "" {
			return filepath.Dir(path)
		}
	}
	return "."
}

func loadOrCreateFedKey(lookup func(string) (string, bool), tursoURL string) (ed25519.PrivateKey, error) {
	raw, err := secretValue(lookup, "SURFACE_FEDERATION_KEY")
	if err != nil {
		return nil, err
	}
	if raw != "" {
		return parseFedKey(raw)
	}
	dir := fedDataDir(tursoURL)
	path := filepath.Join(dir, fedKeyFileName)
	if stored, err := os.ReadFile(path); err == nil {
		return parseFedKey(strings.TrimSpace(string(stored)))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("SURFACE_FEDERATION_KEY")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	seed := base64.StdEncoding.EncodeToString(priv.Seed())
	if err := os.WriteFile(path, []byte(seed+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("SURFACE_FEDERATION_KEY")
	}
	return priv, nil
}

// LoadFederation builds a FederationConfig from flags and the environment.
// Federation stays off unless enabled is true or SURFACE_FEDERATION is set.
func LoadFederation(lookup func(string) (string, bool), tursoURL string, enabled bool, origin, allow, block string, allowPrivate bool) (FederationConfig, error) {
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}
	if !enabled {
		raw, _ := lookup("SURFACE_FEDERATION")
		on, err := parseFederationFlag(raw)
		if err != nil {
			return FederationConfig{}, err
		}
		enabled = on
	}
	if !enabled {
		return FederationConfig{}, nil
	}
	if origin == "" {
		origin, _ = lookup("SURFACE_FEDERATION_ORIGIN")
	}
	normalized, err := connectorclient.NormalizeOrigin(origin)
	if err != nil {
		return FederationConfig{}, fmt.Errorf("SURFACE_FEDERATION_ORIGIN")
	}
	if allow == "" {
		allow, _ = lookup("SURFACE_FEDERATION_ALLOW")
	}
	if block == "" {
		block, _ = lookup("SURFACE_FEDERATION_BLOCK")
	}
	allowList, err := parseFedAllow(allow)
	if err != nil {
		return FederationConfig{}, err
	}
	blockList, err := parseFedBlock(block)
	if err != nil {
		return FederationConfig{}, err
	}
	if !allowPrivate {
		raw, _ := lookup("SURFACE_FEDERATION_ALLOW_PRIVATE")
		allowPrivate, err = parseFederationFlag(raw)
		if err != nil {
			return FederationConfig{}, fmt.Errorf("SURFACE_FEDERATION_ALLOW_PRIVATE is not a boolean")
		}
	}
	key, err := loadOrCreateFedKey(lookup, tursoURL)
	if err != nil {
		return FederationConfig{}, err
	}
	return FederationConfig{
		Enabled:      true,
		Origin:       normalized,
		Key:          key,
		Allow:        allowList,
		Block:        blockList,
		AllowPrivate: allowPrivate,
	}, nil
}

func parseFederationFlag(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "0", "false", "f", "off":
		return false, nil
	case "1", "true", "t", "on":
		return true, nil
	default:
		return false, fmt.Errorf("SURFACE_FEDERATION is not a boolean")
	}
}

func parseRemotePeer(addr string) (connectorclient.RemotePeer, bool) {
	got, err := connectorclient.ParseRemoteAddr(addr)
	if err != nil {
		return connectorclient.RemotePeer{}, false
	}
	return got, true
}
