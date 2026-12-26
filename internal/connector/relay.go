package connector

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Aryagorjipour/surface/internal/relay"
)

const defaultRelayCredentialTTL = 10 * time.Minute

// RelayIssuerConfig is the connector's TURN credential issuer.
// A nil store or empty secret leaves POST /relay/credentials unconfigured.
type RelayIssuerConfig struct {
	Secret       string
	Realm        string
	URLs         []string
	TTL          time.Duration
	Policy       relay.Policy
	Entitlements relay.EntitlementStore
	DefaultQuota int64
}

type relayIssuer struct {
	secret       string
	realm        string
	urls         []string
	ttl          time.Duration
	policy       relay.Policy
	entitlements relay.EntitlementStore
	defaultQuota int64
}

type relayCredentialResponse struct {
	Username   string   `json:"username"`
	Password   string   `json:"password"`
	TTLSeconds int64    `json:"ttl_seconds"`
	URLs       []string `json:"urls"`
	Realm      string   `json:"realm"`
}

type relayErrorBody struct {
	Error string `json:"error"`
}

// SetRelay installs TURN credential issuance. A later call replaces it.
// An empty secret or URL list leaves the route unconfigured.
func (h *Handlers) SetRelay(cfg RelayIssuerConfig) {
	if h == nil {
		return
	}
	if strings.TrimSpace(cfg.Secret) == "" || len(cfg.URLs) == 0 || cfg.Entitlements == nil {
		h.relay = nil
		return
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = defaultRelayCredentialTTL
	}
	realm := strings.TrimSpace(cfg.Realm)
	if realm == "" {
		realm = "surface"
	}
	policy := cfg.Policy
	if policy == "" {
		policy = relay.PolicyPaidOnly
	}
	h.relay = &relayIssuer{
		secret:       cfg.Secret,
		realm:        realm,
		urls:         append([]string(nil), cfg.URLs...),
		ttl:          ttl,
		policy:       policy,
		entitlements: cfg.Entitlements,
		defaultQuota: cfg.DefaultQuota,
	}
}

func (h *Handlers) handleRelayCredentials(w http.ResponseWriter, r *http.Request) {
	identity, ok := h.requireSession(w, r, "relay-credentials")
	if !ok {
		return
	}
	if h.relay == nil {
		h.writeJSON(w, http.StatusServiceUnavailable, relayErrorBody{Error: "relay credential issuance is not configured"})
		return
	}
	if !h.lim().AllowKey(identity) {
		h.reject(w, http.StatusTooManyRequests, "relay-credentials", "too many requests")
		return
	}
	if _, err := relay.Authorize(r.Context(), h.relay.entitlements, h.relay.policy, identity, h.relay.defaultQuota, h.clock()); err != nil {
		h.writeJSON(w, http.StatusForbidden, relayErrorBody{Error: relay.ErrNotEntitled.Error()})
		return
	}
	creds, err := relay.IssueCredentials(h.relay.secret, identity, h.relay.ttl, h.clock())
	if err != nil {
		if h.logger != nil {
			h.logger.Error("relay credentials", "err", err)
		}
		http.Error(w, "relay error", http.StatusInternalServerError)
		return
	}
	ttl := int64(creds.TTL.Seconds())
	if ttl < 1 {
		ttl = 1
	}
	h.writeJSON(w, 0, relayCredentialResponse{
		Username:   creds.Username,
		Password:   creds.Password,
		TTLSeconds: ttl,
		URLs:       append([]string(nil), h.relay.urls...),
		Realm:      h.relay.realm,
	})
}

// LoadRelayIssuer builds a RelayIssuerConfig from environment values.
// Missing secret and URLs returns a zero config, which leaves issuance off.
func LoadRelayIssuer(lookup func(string) (string, bool)) (RelayIssuerConfig, error) {
	if lookup == nil {
		return RelayIssuerConfig{}, nil
	}
	secret, _ := lookup("SURFACE_RELAY_SECRET")
	secret = strings.TrimSpace(secret)
	rawURLs, _ := lookup("SURFACE_RELAY_URLS")
	urls := splitCSV(rawURLs)
	if secret == "" && len(urls) == 0 {
		return RelayIssuerConfig{}, nil
	}
	if secret == "" || len(urls) == 0 {
		return RelayIssuerConfig{}, errRelayIssuerIncomplete
	}
	realm, _ := lookup("SURFACE_RELAY_REALM")
	policyRaw, _ := lookup("SURFACE_RELAY_POLICY")
	policy, err := relay.ParsePolicy(policyRaw)
	if err != nil {
		return RelayIssuerConfig{}, err
	}
	store := relay.NewMemoryEntitlementStore()
	if path, ok := lookup("SURFACE_RELAY_ENTITLEMENTS_FILE"); ok && strings.TrimSpace(path) != "" {
		if err := relay.LoadEntitlementsFile(store, path); err != nil {
			return RelayIssuerConfig{}, err
		}
	}
	var quota int64
	if raw, ok := lookup("SURFACE_RELAY_DEFAULT_QUOTA_BYTES"); ok && strings.TrimSpace(raw) != "" {
		q, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || q < 0 {
			return RelayIssuerConfig{}, errRelayQuota
		}
		quota = q
	}
	return RelayIssuerConfig{
		Secret:       secret,
		Realm:        realm,
		URLs:         urls,
		Policy:       policy,
		Entitlements: store,
		DefaultQuota: quota,
	}, nil
}

var (
	errRelayIssuerIncomplete = errString("SURFACE_RELAY_SECRET and SURFACE_RELAY_URLS are both required to issue relay credentials")
	errRelayQuota            = errString("SURFACE_RELAY_DEFAULT_QUOTA_BYTES is not a non-negative integer")
)

type errString string

func (e errString) Error() string { return string(e) }

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
