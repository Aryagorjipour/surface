package relay

import (
	"sync"
	"time"
)

// Usage is a read-only snapshot of relayed payload bytes.
// It holds counters and timestamps only. It never holds packet content.
type Usage struct {
	PubKey        string    `json:"pubkey"`
	EntitlementID string    `json:"entitlement_id"`
	Bytes         int64     `json:"bytes"`
	UpdatedAt     time.Time `json:"updated_at"`
	QuotaHit      bool      `json:"quota_hit"`
}

type usageKey struct {
	pub string
	ent string
}

type usageRow struct {
	bytes     int64
	updatedAt time.Time
	quotaHit  bool
}

// ByteAccountant records relayed payload bytes per (pubkey, entitlement_id).
type ByteAccountant struct {
	mu   sync.Mutex
	rows map[usageKey]*usageRow
	now  func() time.Time
}

// NewByteAccountant returns an empty accountant.
func NewByteAccountant() *ByteAccountant {
	return &ByteAccountant{rows: make(map[usageKey]*usageRow)}
}

// SetNow replaces the clock used for usage timestamps.
func (a *ByteAccountant) SetNow(now func() time.Time) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.now = now
	a.mu.Unlock()
}

func (a *ByteAccountant) clock() time.Time {
	if a != nil && a.now != nil {
		return a.now()
	}
	return time.Now()
}

// Add records n relayed payload bytes for pubkey and entitlementID.
func (a *ByteAccountant) Add(pubkey, entitlementID string, n int64) {
	_ = a.TryAdd(pubkey, entitlementID, n, 0)
}

// TryAdd records n relayed payload bytes when the identity is still within quota.
// A quota of 0 or less is unlimited. The check and the increment happen under
// one lock so concurrent packets cannot overshoot the quota.
func (a *ByteAccountant) TryAdd(pubkey, entitlementID string, n, quota int64) bool {
	if n < 0 {
		n = 0
	}
	if a == nil || pubkey == "" {
		return quota <= 0 || n == 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rows == nil {
		a.rows = make(map[usageKey]*usageRow)
	}
	key := usageKey{pub: pubkey, ent: entitlementID}
	row := a.rows[key]
	if row == nil {
		row = &usageRow{}
		a.rows[key] = row
	}
	if quota > 0 && row.bytes+n > quota {
		return false
	}
	if n > 0 {
		row.bytes += n
		row.updatedAt = a.clock()
	}
	return true
}

// MarkQuota records that pubkey hit its byte quota.
func (a *ByteAccountant) MarkQuota(pubkey, entitlementID string) {
	if a == nil || pubkey == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rows == nil {
		a.rows = make(map[usageKey]*usageRow)
	}
	key := usageKey{pub: pubkey, ent: entitlementID}
	row := a.rows[key]
	if row == nil {
		row = &usageRow{}
		a.rows[key] = row
	}
	row.quotaHit = true
	row.updatedAt = a.clock()
}

// Bytes returns the total relayed payload bytes for pubkey.
func (a *ByteAccountant) Bytes(pubkey, entitlementID string) int64 {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	row := a.rows[usageKey{pub: pubkey, ent: entitlementID}]
	if row == nil {
		return 0
	}
	return row.bytes
}

// Usage returns the summed snapshot for pubkey across entitlement ids.
func (a *ByteAccountant) Usage(pubkey string) Usage {
	out := Usage{PubKey: pubkey}
	if a == nil || pubkey == "" {
		return out
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, row := range a.rows {
		if key.pub != pubkey || row == nil {
			continue
		}
		out.Bytes += row.bytes
		if row.quotaHit {
			out.QuotaHit = true
		}
		if row.updatedAt.After(out.UpdatedAt) {
			out.UpdatedAt = row.updatedAt
			out.EntitlementID = key.ent
		}
	}
	return out
}

// AllUsage returns a snapshot of every recorded identity.
func (a *ByteAccountant) AllUsage() []Usage {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Usage, 0, len(a.rows))
	for key, row := range a.rows {
		if row == nil {
			continue
		}
		out = append(out, Usage{
			PubKey:        key.pub,
			EntitlementID: key.ent,
			Bytes:         row.bytes,
			UpdatedAt:     row.updatedAt,
			QuotaHit:      row.quotaHit,
		})
	}
	return out
}
