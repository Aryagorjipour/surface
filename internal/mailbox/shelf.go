package mailbox

import (
	"bytes"
	"context"
	"database/sql"
	"time"

	"github.com/Aryagorjipour/surface/pkg/mailboxclient"
)

// Shelf is the connector store for sealed drops.
type Shelf struct {
	db  *sql.DB
	ttl time.Duration
	now func() time.Time
}

// NewShelf returns a shelf that expires rows after ttl.
// now defaults to time.Now when nil.
func NewShelf(db *sql.DB, ttl time.Duration, now func() time.Time) (*Shelf, error) {
	if db == nil || ttl <= 0 {
		return nil, mailboxclient.ErrInvalid
	}
	if now == nil {
		now = time.Now
	}
	return &Shelf{db: db, ttl: ttl, now: now}, nil
}

// Migrate creates the mailbox table and slot index.
func Migrate(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return mailboxclient.ErrInvalid
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS mailbox (
			id TEXT PRIMARY KEY,
			slot TEXT NOT NULL,
			body BLOB NOT NULL,
			expires_at INTEGER NOT NULL
		)`)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS mailbox_slot ON mailbox (slot, expires_at)`)
	return err
}

// Remove drops the mailbox table.
func Remove(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return mailboxclient.ErrInvalid
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS mailbox`)
	return err
}

// Stage inserts one body for id with expires_at = now+ttl.
// The same id and the same bytes leave expires_at unchanged.
// The same id and different bytes return mailboxclient.ErrConflict.
func (s *Shelf) Stage(ctx context.Context, id mailboxclient.DropID, slot mailboxclient.Slot, body mailboxclient.Ciphertext) error {
	if s == nil || s.db == nil {
		return mailboxclient.ErrInvalid
	}
	raw := body.Bytes()
	n := len(raw)
	if n < mailboxclient.MinBytes || n > mailboxclient.MaxBytes {
		return mailboxclient.ErrTooBig
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	exp := s.now().Add(s.ttl).Unix()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO mailbox (id, slot, body, expires_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(id) DO NOTHING`, id.String(), slot.String(), raw, exp); err != nil {
		return err
	}
	var existing []byte
	if err := tx.QueryRowContext(ctx, `SELECT body FROM mailbox WHERE id = ?`, id.String()).Scan(&existing); err != nil {
		return err
	}
	if !bytes.Equal(existing, raw) {
		return mailboxclient.ErrConflict
	}
	return tx.Commit()
}

// Pull returns at most 32 unexpired rows for slot, oldest expiry first.
// It does not delete.
func (s *Shelf) Pull(ctx context.Context, slot mailboxclient.Slot, now time.Time) ([]mailboxclient.Stored, error) {
	if s == nil || s.db == nil {
		return nil, mailboxclient.ErrInvalid
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, body FROM mailbox
		WHERE slot = ? AND expires_at > ?
		ORDER BY expires_at ASC, id ASC
		LIMIT ?`, slot.String(), now.Unix(), pullLimit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []mailboxclient.Stored{}
	for rows.Next() {
		var idText string
		var blob []byte
		if err := rows.Scan(&idText, &blob); err != nil {
			return nil, err
		}
		id, err := mailboxclient.ParseDropID(idText)
		if err != nil {
			return nil, mailboxclient.ErrInvalid
		}
		out = append(out, mailboxclient.Stored{ID: id, Body: mailboxclient.RawCiphertext(blob)})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// SlotOfID returns the slot stored for id. A missing row is mailboxclient.ErrInvalid.
func (s *Shelf) SlotOfID(ctx context.Context, id mailboxclient.DropID) (mailboxclient.Slot, error) {
	if s == nil || s.db == nil {
		return mailboxclient.Slot{}, mailboxclient.ErrInvalid
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var text string
	err := s.db.QueryRowContext(ctx, `SELECT slot FROM mailbox WHERE id = ?`, id.String()).Scan(&text)
	if err == sql.ErrNoRows {
		return mailboxclient.Slot{}, mailboxclient.ErrInvalid
	}
	if err != nil {
		return mailboxclient.Slot{}, err
	}
	return mailboxclient.ParseSlot(text)
}

// Delete removes id. A missing row is success.
func (s *Shelf) Delete(ctx context.Context, id mailboxclient.DropID) error {
	if s == nil || s.db == nil {
		return mailboxclient.ErrInvalid
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM mailbox WHERE id = ?`, id.String())
	return err
}

// Expire deletes rows whose expires_at is at or before now.
func (s *Shelf) Expire(ctx context.Context, now time.Time) error {
	if s == nil || s.db == nil {
		return mailboxclient.ErrInvalid
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM mailbox WHERE expires_at <= ?`, now.Unix())
	return err
}

// RunExpire deletes due rows on each tick until ctx ends.
// The returned function waits until that loop has stopped.
func (s *Shelf) RunExpire(ctx context.Context, every time.Duration) func() {
	if every <= 0 {
		every = time.Second
	}
	if ctx == nil {
		ctx = context.Background()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if s != nil {
					_ = s.Expire(context.Background(), s.now())
				}
			}
		}
	}()
	return func() { <-done }
}

func (s *Shelf) count(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mailbox`).Scan(&n)
	return n, err
}

const pullLimit = 32
