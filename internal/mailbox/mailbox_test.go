package mailbox

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/mailboxclient"
	_ "github.com/tursodatabase/libsql-client-go/libsql"
	_ "modernc.org/sqlite"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "m.db")
	db, err := sql.Open("libsql", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	return db
}

func mustID(t *testing.T) mailboxclient.DropID {
	t.Helper()
	id, err := mailboxclient.NewDropID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestShelfIdempotentExpireDelete(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if err := Remove(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	names := tableNames(t, db)
	if len(names) != 1 || names[0] != "mailbox" {
		t.Fatalf("tables %v", names)
	}
	var indexes int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'mailbox_slot'`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	if indexes != 1 {
		t.Fatalf("mailbox_slot indexes %d", indexes)
	}
	now := time.Unix(1_700_000_000, 0)
	shelf, err := NewShelf(db, time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewShelf(nil, time.Hour, time.Now); !errors.Is(err, mailboxclient.ErrInvalid) {
		t.Fatalf("nil db: %v", err)
	}
	if _, err := NewShelf(db, 0, time.Now); !errors.Is(err, mailboxclient.ErrInvalid) {
		t.Fatalf("zero ttl: %v", err)
	}
	id := mustID(t)
	var slot mailboxclient.Slot
	slotBytes := make([]byte, 32)
	slotBytes[0] = 9
	parsed, err := mailboxclient.ParseSlot(hexSlot(slotBytes))
	if err != nil {
		t.Fatal(err)
	}
	slot = parsed
	body := mailboxclient.RawCiphertext(bytes.Repeat([]byte{2}, mailboxclient.MinBytes))
	if err := shelf.Stage(ctx, id, slot, body); err != nil {
		t.Fatal(err)
	}
	var exp int64
	if err := db.QueryRowContext(ctx, `SELECT expires_at FROM mailbox WHERE id = ?`, id.String()).Scan(&exp); err != nil {
		t.Fatal(err)
	}
	want := now.Add(time.Hour).Unix()
	if exp != want {
		t.Fatalf("expires %d want %d", exp, want)
	}
	now = now.Add(3 * time.Hour)
	if err := shelf.Stage(ctx, id, slot, body); err != nil {
		t.Fatal(err)
	}
	var exp2 int64
	var got []byte
	if err := db.QueryRowContext(ctx, `SELECT body, expires_at FROM mailbox WHERE id = ?`, id.String()).Scan(&got, &exp2); err != nil {
		t.Fatal(err)
	}
	if exp2 != want || !bytes.Equal(got, body.Bytes()) {
		t.Fatalf("replay expires %d body changed %v", exp2, !bytes.Equal(got, body.Bytes()))
	}
	n, err := shelf.count(ctx)
	if err != nil || n != 1 {
		t.Fatalf("count %d %v", n, err)
	}
	otherRaw := append([]byte(nil), body.Bytes()...)
	otherRaw[0] ^= 0xff
	other := mailboxclient.RawCiphertext(otherRaw)
	if err := shelf.Stage(ctx, id, slot, other); !errors.Is(err, mailboxclient.ErrConflict) {
		t.Fatalf("conflict: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT body, expires_at FROM mailbox WHERE id = ?`, id.String()).Scan(&got, &exp2); err != nil {
		t.Fatal(err)
	}
	if exp2 != want || !bytes.Equal(got, body.Bytes()) {
		t.Fatal("conflict changed the row")
	}
	shortBody := mailboxclient.RawCiphertext([]byte{1, 2, 3})
	if err := shelf.Stage(ctx, mustID(t), slot, shortBody); !errors.Is(err, mailboxclient.ErrTooBig) {
		t.Fatalf("short: %v", err)
	}
	huge := mailboxclient.RawCiphertext(bytes.Repeat([]byte{3}, mailboxclient.MaxBytes+1))
	if err := shelf.Stage(ctx, mustID(t), slot, huge); !errors.Is(err, mailboxclient.ErrTooBig) {
		t.Fatalf("huge: %v", err)
	}
	missing := mustID(t)
	if err := shelf.Delete(ctx, missing); err != nil {
		t.Fatal(err)
	}
	if n, err = shelf.count(ctx); err != nil || n != 1 {
		t.Fatalf("after missing delete %d %v", n, err)
	}
	if err := shelf.Expire(ctx, time.Unix(want, 0)); err != nil {
		t.Fatal(err)
	}
	if n, err = shelf.count(ctx); err != nil || n != 0 {
		t.Fatalf("after expire %d %v", n, err)
	}
	pulled, err := shelf.Pull(ctx, slot, time.Unix(want, 0))
	if err != nil || len(pulled) != 0 {
		t.Fatalf("pull after expire %d %v", len(pulled), err)
	}
	if err := Remove(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := Remove(ctx, db); err != nil {
		t.Fatal(err)
	}
	names = tableNames(t, db)
	if len(names) != 0 {
		t.Fatalf("after remove %v", names)
	}
}

func TestPullLimit(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	shelf, err := NewShelf(db, time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	slotBytes := make([]byte, 32)
	slotBytes[1] = 4
	slot, err := mailboxclient.ParseSlot(hexSlot(slotBytes))
	if err != nil {
		t.Fatal(err)
	}
	body := mailboxclient.RawCiphertext(bytes.Repeat([]byte{1}, mailboxclient.MinBytes))
	ids := make([]mailboxclient.DropID, 33)
	for i := range ids {
		ids[i] = mustID(t)
		if err := shelf.Stage(ctx, ids[i], slot, body); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
	}
	got, err := shelf.Pull(ctx, slot, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != pullLimit {
		t.Fatalf("pull %d", len(got))
	}
	for i := range got {
		if got[i].ID != ids[i] {
			t.Fatalf("order %d got %s want %s", i, got[i].ID, ids[i])
		}
	}
	again, err := shelf.Pull(ctx, slot, now)
	if err != nil || len(again) != len(got) {
		t.Fatalf("second pull %d %v", len(again), err)
	}
}

func tableNames(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return names
}

func hexSlot(raw []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, len(raw)*2)
	for i, b := range raw {
		out[i*2] = hexdigits[b>>4]
		out[i*2+1] = hexdigits[b&0x0f]
	}
	return string(out)
}
