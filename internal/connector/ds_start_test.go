package connector

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"testing"

	"github.com/Aryagorjipour/surface/internal/relay"
)

var dsTableNames = []string{"ds_key_packages", "ds_channels", "ds_handshake", "ds_messages"}

func sqliteTables(t *testing.T, db *sql.DB) map[string]bool {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		out[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDSTablesCreatedAtStartWhenChannelsEnabled(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	before := sqliteTables(t, store.db)
	for _, name := range dsTableNames {
		if before[name] {
			t.Fatalf("fresh db already has %s", name)
		}
	}

	h.SetChannels(ChannelsConfig{Enabled: true, Policy: relay.PolicyOpen, Entitlements: relay.NewMemoryEntitlementStore()})

	after := sqliteTables(t, store.db)
	for _, name := range dsTableNames {
		if !after[name] {
			t.Fatalf("channels enabled at start: missing table %s", name)
		}
	}
}

func TestDSTablesNotCreatedWhenChannelsDisabled(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.SetChannels(ChannelsConfig{})

	after := sqliteTables(t, store.db)
	for _, name := range dsTableNames {
		if after[name] {
			t.Fatalf("channels disabled: created table %s", name)
		}
	}
}

func TestDSMigrateIdempotentAfterStart(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.SetChannels(ChannelsConfig{Enabled: true, Policy: relay.PolicyOpen, Entitlements: relay.NewMemoryEntitlementStore()})
	if err := migrateDS(context.Background(), store.db); err != nil {
		t.Fatal(err)
	}
	after := sqliteTables(t, store.db)
	for _, name := range dsTableNames {
		if !after[name] {
			t.Fatalf("second migrate dropped %s", name)
		}
	}
}
