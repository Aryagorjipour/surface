package connector

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	_ "github.com/tursodatabase/libsql-client-go/libsql"
	_ "modernc.org/sqlite"
)

type Store struct {
	db     *sql.DB
	encKey []byte
	now    func() time.Time
	window time.Duration
}

// SetNow replaces the clock used for last_seen and staleness.
func (s *Store) SetNow(now func() time.Time) {
	if s == nil || now == nil {
		return
	}
	s.now = now
}

// SetSilenceWindow installs the operator window. Open does not choose it.
func (s *Store) SetSilenceWindow(window time.Duration) {
	if s == nil {
		return
	}
	s.window = window
}

func (s *Store) clock() time.Time {
	if s.now == nil {
		return time.Now()
	}
	return s.now()
}

func (s *Store) silenceWindow() time.Duration {
	if s.window > 0 {
		return s.window
	}
	return DefaultExpiryConfig().SilenceWindow
}

func Open(ctx context.Context, url, token string, encKey []byte) (*Store, error) {
	if len(encKey) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes")
	}

	dsn := url
	isFile := strings.HasPrefix(url, "file:")

	var filePath string
	if isFile {
		filePath = sqliteFilePath(url)
		if err := os.MkdirAll(filepath.Dir(filePath), 0o700); err != nil {
			return nil, fmt.Errorf("create data dir: %w", err)
		}
		if err := ensureSQLiteFile(filePath); err != nil {
			return nil, fmt.Errorf("create sqlite file: %w", err)
		}
	} else if token != "" {
		dsn = fmt.Sprintf("%s?authToken=%s", url, token)
	}

	db, err := sql.Open("libsql", dsn)
	if err != nil {
		return nil, fmt.Errorf("open turso: %w", err)
	}
	// A file database is one SQLite file. A second connection returns SQLITE_BUSY.
	if isFile {
		db.SetMaxOpenConns(1)
	}

	if err := db.PingContext(ctx); err != nil {
		if cerr := db.Close(); cerr != nil {
			return nil, fmt.Errorf("ping turso: %w; close: %v", err, cerr)
		}
		return nil, fmt.Errorf("ping turso: %w", err)
	}
	if isFile {
		if err := restrictSQLiteFiles(filePath); err != nil {
			if cerr := db.Close(); cerr != nil {
				return nil, fmt.Errorf("restrict sqlite files: %w; close: %v", err, cerr)
			}
			return nil, fmt.Errorf("restrict sqlite files: %w", err)
		}
	}

	s := &Store{db: db, encKey: encKey}
	if err := s.migrate(ctx); err != nil {
		if cerr := db.Close(); cerr != nil {
			return nil, fmt.Errorf("migrate: %w; close: %v", err, cerr)
		}
		return nil, err
	}
	if isFile {
		if err := restrictSQLiteFiles(filePath); err != nil {
			if cerr := db.Close(); cerr != nil {
				return nil, fmt.Errorf("restrict sqlite files: %w; close: %v", err, cerr)
			}
			return nil, fmt.Errorf("restrict sqlite files: %w", err)
		}
	}
	return s, nil
}

func sqliteFilePath(url string) string {
	path := strings.TrimPrefix(url, "file:")
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	return path
}

func ensureSQLiteFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

func restrictSQLiteFiles(path string) error {
	for _, name := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		if err := os.Chmod(name, 0o600); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func (s *Store) migrate(ctx context.Context) error {
	const schema = `
	CREATE TABLE IF NOT EXISTS peers (
		key TEXT PRIMARY KEY,
		address_enc BLOB NOT NULL,
		address_nonce BLOB NOT NULL,
		state TEXT NOT NULL,
		last_seen INTEGER NOT NULL,
		identity TEXT NOT NULL DEFAULT '',
		mailbox_key TEXT NOT NULL DEFAULT ''
	);`
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `ALTER TABLE peers ADD COLUMN identity TEXT NOT NULL DEFAULT ''`)
	if err != nil && !duplicateColumn(err) {
		return err
	}
	_, err = s.db.ExecContext(ctx, `ALTER TABLE peers ADD COLUMN mailbox_key TEXT NOT NULL DEFAULT ''`)
	if err != nil && !duplicateColumn(err) {
		return err
	}
	return s.dropLegacyPeers(ctx)
}

// dropLegacyPeers removes name-keyed rows left from before public-key identity.
// A kept row has a canonical unpadded base64url 32-byte key.
func (s *Store) dropLegacyPeers(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT key FROM peers`)
	if err != nil {
		return err
	}
	var drop []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			_ = rows.Close()
			return err
		}
		if !session.ValidPublic(key) {
			drop = append(drop, key)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, key := range drop {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM peers WHERE key = ?`, key); err != nil {
			return err
		}
	}
	return nil
}

func duplicateColumn(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column")
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) UpsertPeer(ctx context.Context, key, address, state, identity string) error {
	return s.UpsertPeerMailbox(ctx, key, address, state, identity, "")
}

func (s *Store) UpsertPeerMailbox(ctx context.Context, key, address, state, identity, mailboxKey string) error {
	if key == "" || address == "" || state == "" {
		return fmt.Errorf("key, address and state are required")
	}

	ct, nonce, err := encrypt(s.encKey, address)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}

	const q = `
	INSERT INTO peers (key, address_enc, address_nonce, state, last_seen, identity, mailbox_key)
	VALUES (?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(key) DO UPDATE SET
		address_enc = excluded.address_enc,
		address_nonce = excluded.address_nonce,
		state = excluded.state,
		last_seen = excluded.last_seen,
		identity = excluded.identity,
		mailbox_key = CASE WHEN excluded.mailbox_key = '' THEN peers.mailbox_key ELSE excluded.mailbox_key END;`

	_, err = s.db.ExecContext(ctx, q, key, ct, nonce, state, s.clock().Unix(), identity, mailboxKey)
	return err
}

// MailboxKeyOf returns the mailbox public key registered for identity.
func (s *Store) MailboxKeyOf(ctx context.Context, identity string) (string, error) {
	if s == nil || s.db == nil || identity == "" {
		return "", fmt.Errorf("peer not found")
	}
	var mailboxKey string
	err := s.db.QueryRowContext(ctx, `SELECT mailbox_key FROM peers WHERE key = ?`, identity).Scan(&mailboxKey)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("peer not found")
	}
	if err != nil {
		return "", err
	}
	return mailboxKey, nil
}

// Prune deletes peers whose last_seen is strictly older than now-window.
// It returns the deleted keys. It does not decrypt addresses and it does not log keys.
func (s *Store) Prune(ctx context.Context, now time.Time, window time.Duration) ([]string, error) {
	cutoff := now.Add(-window).Unix()
	rows, err := s.db.QueryContext(ctx, `SELECT key FROM peers WHERE last_seen < ?`, cutoff)
	if err != nil {
		return nil, err
	}
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			_ = rows.Close()
			return nil, err
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, nil
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM peers WHERE last_seen < ?`, cutoff); err != nil {
		return nil, err
	}
	return keys, nil
}

// CountLivePeers counts rows whose last_seen is still inside the silence window.
// The query does not select keys and does not decrypt addresses.
func (s *Store) CountLivePeers(ctx context.Context, now time.Time, window time.Duration) (int, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("no store")
	}
	cutoff := now.Add(-window).Unix()
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM peers WHERE last_seen >= ?`, cutoff).Scan(&n)
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (s *Store) GetPeer(ctx context.Context, key string) (address, state, identity string, lastSeen time.Time, err error) {
	const q = `SELECT address_enc, address_nonce, state, last_seen, identity FROM peers WHERE key = ?`
	var ct, nonce []byte
	var ts int64
	err = s.db.QueryRowContext(ctx, q, key).Scan(&ct, &nonce, &state, &ts, &identity)
	if err == sql.ErrNoRows {
		return "", "", "", time.Time{}, fmt.Errorf("peer not found")
	}
	if err != nil {
		return "", "", "", time.Time{}, err
	}
	if PeerStale(ts, s.clock(), s.silenceWindow()) {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM peers WHERE key = ?`, key); err != nil {
			return "", "", "", time.Time{}, err
		}
		return "", "", "", time.Time{}, fmt.Errorf("peer not found")
	}

	address, err = decrypt(s.encKey, ct, nonce)
	if err != nil {
		return "", "", "", time.Time{}, fmt.Errorf("decrypt: %w", err)
	}
	lastSeen = time.Unix(ts, 0)
	return address, state, identity, lastSeen, nil
}

func encrypt(key []byte, plaintext string) (ciphertext, nonce []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	ciphertext = gcm.Seal(nil, nonce, []byte(plaintext), nil)
	return ciphertext, nonce, nil
}

func decrypt(key, ciphertext, nonce []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	pt, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}
