package relay

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPaidOnlyAndOpenPolicy(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryEntitlementStore()
	paid := testPub(t)
	free := testPub(t)
	unknown := testPub(t)
	now := time.Now()

	if err := store.Grant(ctx, Entitlement{PubKey: paid, Plan: PlanPaid, Active: true, EntitlementID: "p1"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Grant(ctx, Entitlement{PubKey: free, Plan: PlanFree, Active: true, EntitlementID: "f1"}); err != nil {
		t.Fatal(err)
	}

	if _, err := Authorize(ctx, store, PolicyPaidOnly, paid, 0, now); err != nil {
		t.Fatalf("paid: %v", err)
	}
	if _, err := Authorize(ctx, store, PolicyPaidOnly, free, 0, now); err != ErrNotEntitled {
		t.Fatalf("free paid-only: %v", err)
	}
	if _, err := Authorize(ctx, store, PolicyPaidOnly, unknown, 0, now); err != ErrNotEntitled {
		t.Fatalf("unknown paid-only: %v", err)
	}
	ent, err := Authorize(ctx, store, PolicyOpen, unknown, 1234, now)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if ent.ByteQuota != 1234 || ent.EntitlementID != openEntitlementID {
		t.Fatalf("open ent %+v", ent)
	}

	if err := store.Revoke(ctx, paid); err != nil {
		t.Fatal(err)
	}
	if _, err := Authorize(ctx, store, PolicyPaidOnly, paid, 0, now); err != ErrNotEntitled {
		t.Fatalf("revoked: %v", err)
	}
}

func TestLoadEntitlementsJSON(t *testing.T) {
	store := NewMemoryEntitlementStore()
	pub := testPub(t)
	raw := []byte(`[{"pubkey":"` + pub + `","plan":"enterprise","byte_quota":99,"entitlement_id":"e1"}]`)
	if err := LoadEntitlementsJSON(store, raw); err != nil {
		t.Fatal(err)
	}
	got, err := store.Check(context.Background(), pub)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Active || got.Plan != PlanEnterprise || got.ByteQuota != 99 || got.EntitlementID != "e1" {
		t.Fatalf("%+v", got)
	}
}

func TestAccountantSnapshotsHoldNoPayload(t *testing.T) {
	a := NewByteAccountant()
	pub := testPub(t)
	a.Add(pub, "e1", 40)
	a.Add(pub, "e1", 2)
	got := a.Usage(pub)
	if got.Bytes != 42 {
		t.Fatalf("bytes %d", got.Bytes)
	}
	all := a.AllUsage()
	if len(all) != 1 || all[0].Bytes != 42 {
		t.Fatalf("%+v", all)
	}
}

func TestTryAddDoesNotOvershootQuota(t *testing.T) {
	a := NewByteAccountant()
	pub := testPub(t)
	const quota int64 = 100
	var accepted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a.TryAdd(pub, "e1", 10, quota) {
				accepted.Add(10)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != quota {
		t.Fatalf("accepted %d want %d", accepted.Load(), quota)
	}
	if got := a.Usage(pub).Bytes; got != quota {
		t.Fatalf("counted %d want %d", got, quota)
	}
	if a.TryAdd(pub, "e1", 1, quota) {
		t.Fatal("accepted bytes past quota")
	}
}
