package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
)

const (
	// PlanFree is an unpaid identity.
	PlanFree = "free"
	// PlanPaid is a paid identity.
	PlanPaid = "paid"
	// PlanEnterprise is an enterprise identity.
	PlanEnterprise = "enterprise"

	// PolicyPaidOnly allows only active paid or enterprise entitlements.
	PolicyPaidOnly Policy = "paid"
	// PolicyOpen allows any valid identity public key.
	PolicyOpen Policy = "open"

	openEntitlementID = "open"

	defaultPaidQuota       int64 = 10 << 30
	defaultEnterpriseQuota int64 = 100 << 30
)

var (
	// ErrNoEntitlement is returned when the store has no row for the public key.
	ErrNoEntitlement = errors.New("no entitlement")
	// ErrNotEntitled is returned when policy refuses the identity.
	ErrNotEntitled = errors.New("relay requires an active paid or enterprise entitlement")
	// ErrInvalidEntitlement is returned when a grant is malformed.
	ErrInvalidEntitlement = errors.New("invalid entitlement")
)

// Policy is the relay admission mode.
type Policy string

// Entitlement is one identity's relay grant.
type Entitlement struct {
	PubKey        string    `json:"pubkey"`
	Plan          string    `json:"plan"`
	Active        bool      `json:"active"`
	ByteQuota     int64     `json:"byte_quota"`
	EntitlementID string    `json:"entitlement_id"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// EntitlementStore stores relay grants keyed by identity public key.
type EntitlementStore interface {
	Check(ctx context.Context, pubkey string) (Entitlement, error)
	Grant(ctx context.Context, ent Entitlement) error
	Revoke(ctx context.Context, pubkey string) error
}

// MemoryEntitlementStore is a thread-safe in-memory EntitlementStore.
type MemoryEntitlementStore struct {
	mu   sync.RWMutex
	byPK map[string]Entitlement
}

// NewMemoryEntitlementStore returns an empty store.
func NewMemoryEntitlementStore() *MemoryEntitlementStore {
	return &MemoryEntitlementStore{byPK: make(map[string]Entitlement)}
}

// Check returns the stored entitlement for pubkey.
func (s *MemoryEntitlementStore) Check(_ context.Context, pubkey string) (Entitlement, error) {
	if s == nil || !session.ValidPublic(pubkey) {
		return Entitlement{}, ErrNoEntitlement
	}
	s.mu.RLock()
	ent, ok := s.byPK[pubkey]
	s.mu.RUnlock()
	if !ok {
		return Entitlement{}, ErrNoEntitlement
	}
	return ent, nil
}

// Grant inserts or replaces the entitlement for ent.PubKey.
func (s *MemoryEntitlementStore) Grant(_ context.Context, ent Entitlement) error {
	if s == nil {
		return ErrInvalidEntitlement
	}
	if err := validateEntitlement(ent); err != nil {
		return err
	}
	if ent.EntitlementID == "" {
		ent.EntitlementID = ent.PubKey
	}
	s.mu.Lock()
	if s.byPK == nil {
		s.byPK = make(map[string]Entitlement)
	}
	s.byPK[ent.PubKey] = ent
	s.mu.Unlock()
	return nil
}

// Revoke marks the entitlement for pubkey inactive. A missing row is a no-op.
func (s *MemoryEntitlementStore) Revoke(_ context.Context, pubkey string) error {
	if s == nil || pubkey == "" {
		return ErrInvalidEntitlement
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byPK[pubkey]
	if !ok {
		return nil
	}
	ent.Active = false
	s.byPK[pubkey] = ent
	return nil
}

func validateEntitlement(ent Entitlement) error {
	if !session.ValidPublic(ent.PubKey) {
		return ErrInvalidEntitlement
	}
	switch ent.Plan {
	case PlanFree, PlanPaid, PlanEnterprise:
	default:
		return ErrInvalidEntitlement
	}
	if ent.ByteQuota < 0 {
		return ErrInvalidEntitlement
	}
	return nil
}

// ParsePolicy accepts paid, paid-only, or open.
func ParsePolicy(raw string) (Policy, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "paid", "paid-only", "paidonly":
		return PolicyPaidOnly, nil
	case "open":
		return PolicyOpen, nil
	default:
		return "", fmt.Errorf("unknown relay policy")
	}
}

// DefaultQuota returns the default byte quota for plan.
// A configured default overrides the plan default when positive.
func DefaultQuota(plan string, configured int64) int64 {
	if configured > 0 {
		return configured
	}
	switch plan {
	case PlanEnterprise:
		return defaultEnterpriseQuota
	case PlanPaid:
		return defaultPaidQuota
	default:
		return 0
	}
}

// Authorize applies policy to the live store row for pubkey.
func Authorize(ctx context.Context, store EntitlementStore, policy Policy, pubkey string, defaultQuota int64, now time.Time) (Entitlement, error) {
	if !session.ValidPublic(pubkey) {
		return Entitlement{}, ErrNotEntitled
	}
	if now.IsZero() {
		now = time.Now()
	}
	if policy == "" {
		policy = PolicyPaidOnly
	}
	var ent Entitlement
	var err error
	if store != nil {
		ent, err = store.Check(ctx, pubkey)
	} else {
		err = ErrNoEntitlement
	}
	if err != nil && !errors.Is(err, ErrNoEntitlement) {
		return Entitlement{}, err
	}
	found := err == nil
	if found {
		if !ent.Active {
			if policy == PolicyOpen {
				return openEntitlement(pubkey, defaultQuota), nil
			}
			return Entitlement{}, ErrNotEntitled
		}
		if !ent.ExpiresAt.IsZero() && !now.Before(ent.ExpiresAt) {
			if policy == PolicyOpen {
				return openEntitlement(pubkey, defaultQuota), nil
			}
			return Entitlement{}, ErrNotEntitled
		}
		if policy == PolicyPaidOnly && ent.Plan != PlanPaid && ent.Plan != PlanEnterprise {
			return Entitlement{}, ErrNotEntitled
		}
		if ent.ByteQuota == 0 {
			ent.ByteQuota = DefaultQuota(ent.Plan, defaultQuota)
		}
		if ent.EntitlementID == "" {
			ent.EntitlementID = pubkey
		}
		if ent.PubKey == "" {
			ent.PubKey = pubkey
		}
		return ent, nil
	}
	if policy == PolicyOpen {
		return openEntitlement(pubkey, defaultQuota), nil
	}
	return Entitlement{}, ErrNotEntitled
}

func openEntitlement(pubkey string, defaultQuota int64) Entitlement {
	return Entitlement{
		PubKey:        pubkey,
		Plan:          PlanFree,
		Active:        true,
		ByteQuota:     defaultQuota,
		EntitlementID: openEntitlementID,
	}
}

type entitlementJSON struct {
	PubKey        string    `json:"pubkey"`
	Plan          string    `json:"plan"`
	Active        *bool     `json:"active"`
	ByteQuota     int64     `json:"byte_quota"`
	EntitlementID string    `json:"entitlement_id"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type entitlementFile struct {
	Entitlements []entitlementJSON `json:"entitlements"`
}

// LoadEntitlementsJSON grants every row from raw JSON into store.
// raw may be a list or an object with an "entitlements" list.
// An omitted active field defaults to true.
func LoadEntitlementsJSON(store EntitlementStore, raw []byte) error {
	if store == nil {
		return ErrInvalidEntitlement
	}
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		return nil
	}
	var list []entitlementJSON
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &list); err != nil {
			return err
		}
	} else {
		var file entitlementFile
		if err := json.Unmarshal(raw, &file); err != nil {
			return err
		}
		list = file.Entitlements
	}
	ctx := context.Background()
	for _, row := range list {
		if err := store.Grant(ctx, row.entitlement()); err != nil {
			return err
		}
	}
	return nil
}

func (row entitlementJSON) entitlement() Entitlement {
	active := true
	if row.Active != nil {
		active = *row.Active
	}
	plan := row.Plan
	if plan == "" {
		plan = PlanPaid
	}
	return Entitlement{
		PubKey:        row.PubKey,
		Plan:          plan,
		Active:        active,
		ByteQuota:     row.ByteQuota,
		EntitlementID: row.EntitlementID,
		ExpiresAt:     row.ExpiresAt,
	}
}

// LoadEntitlementsFile reads path and grants each row into store.
func LoadEntitlementsFile(store EntitlementStore, path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return LoadEntitlementsJSON(store, raw)
}
