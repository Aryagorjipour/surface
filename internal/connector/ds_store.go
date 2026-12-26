package connector

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

var (
	errDSNotFound = errors.New("channel not found")
	errDSConflict = errors.New("conflicting commit epoch")
	errDSStale    = errors.New("stale commit epoch")
)

type dsMember struct {
	Identity string `json:"identity"`
	Leaf     uint32 `json:"leaf"`
}

type dsChannel struct {
	ID         string
	Mode       string
	Epoch      uint64
	Owner      string
	Publishers []string
	Members    []dsMember
}

type dsBlob struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"`
	Epoch     uint64 `json:"epoch"`
	Recipient string `json:"recipient,omitempty"`
	Sender    string `json:"sender"`
	Blob      []byte `json:"blob"`
}

func migrateDS(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errDSNotFound
	}
	_, err := db.ExecContext(ctx, `
	CREATE TABLE IF NOT EXISTS ds_key_packages (
		identity TEXT PRIMARY KEY,
		blob BLOB NOT NULL
	);
	CREATE TABLE IF NOT EXISTS ds_channels (
		id TEXT PRIMARY KEY,
		mode TEXT NOT NULL,
		epoch INTEGER NOT NULL,
		owner TEXT NOT NULL,
		publishers TEXT NOT NULL,
		members TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS ds_handshake (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		channel TEXT NOT NULL,
		kind TEXT NOT NULL,
		epoch INTEGER NOT NULL,
		recipient TEXT NOT NULL DEFAULT '',
		sender TEXT NOT NULL,
		blob BLOB NOT NULL
	);
	CREATE TABLE IF NOT EXISTS ds_messages (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		channel TEXT NOT NULL,
		epoch INTEGER NOT NULL,
		sender TEXT NOT NULL,
		blob BLOB NOT NULL
	);`)
	return err
}

func putKeyPackage(ctx context.Context, db *sql.DB, identity string, blob []byte) error {
	_, err := db.ExecContext(ctx, `INSERT INTO ds_key_packages(identity, blob) VALUES(?, ?)
		ON CONFLICT(identity) DO UPDATE SET blob=excluded.blob`, identity, blob)
	return err
}

func getKeyPackage(ctx context.Context, db *sql.DB, identity string) ([]byte, error) {
	var blob []byte
	err := db.QueryRowContext(ctx, `SELECT blob FROM ds_key_packages WHERE identity = ?`, identity).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errDSNotFound
	}
	return blob, err
}

func insertChannel(ctx context.Context, db *sql.DB, ch dsChannel) error {
	pubs, err := json.Marshal(ch.Publishers)
	if err != nil {
		return err
	}
	members, err := json.Marshal(ch.Members)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO ds_channels(id, mode, epoch, owner, publishers, members) VALUES(?, ?, ?, ?, ?, ?)`,
		ch.ID, ch.Mode, ch.Epoch, ch.Owner, pubs, members)
	return err
}

func loadChannel(ctx context.Context, db *sql.DB, id string) (dsChannel, error) {
	var ch dsChannel
	var pubs, members string
	err := db.QueryRowContext(ctx, `SELECT id, mode, epoch, owner, publishers, members FROM ds_channels WHERE id = ?`, id).
		Scan(&ch.ID, &ch.Mode, &ch.Epoch, &ch.Owner, &pubs, &members)
	if errors.Is(err, sql.ErrNoRows) {
		return dsChannel{}, errDSNotFound
	}
	if err != nil {
		return dsChannel{}, err
	}
	if err := json.Unmarshal([]byte(pubs), &ch.Publishers); err != nil {
		return dsChannel{}, err
	}
	if err := json.Unmarshal([]byte(members), &ch.Members); err != nil {
		return dsChannel{}, err
	}
	return ch, nil
}

func saveChannel(ctx context.Context, db *sql.DB, ch dsChannel) error {
	pubs, err := json.Marshal(ch.Publishers)
	if err != nil {
		return err
	}
	members, err := json.Marshal(ch.Members)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `UPDATE ds_channels SET epoch = ?, publishers = ?, members = ? WHERE id = ?`,
		ch.Epoch, pubs, members, ch.ID)
	return err
}

// advanceChannelCommit stores the next epoch and the winning commit together.
// The UPDATE succeeds only when the channel is still at expectEpoch.
func advanceChannelCommit(ctx context.Context, db *sql.DB, ch dsChannel, expectEpoch uint64, sender string, blob []byte) error {
	pubs, err := json.Marshal(ch.Publishers)
	if err != nil {
		return err
	}
	members, err := json.Marshal(ch.Members)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE ds_channels SET epoch = ?, publishers = ?, members = ? WHERE id = ? AND epoch = ?`,
		ch.Epoch, pubs, members, ch.ID, expectEpoch)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errDSStale
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ds_handshake(channel, kind, epoch, recipient, sender, blob) VALUES(?, ?, ?, ?, ?, ?)`,
		ch.ID, "commit", expectEpoch, "", sender, blob); err != nil {
		return err
	}
	return tx.Commit()
}

func insertHandshake(ctx context.Context, db *sql.DB, channel, kind string, epoch uint64, recipient, sender string, blob []byte) error {
	_, err := db.ExecContext(ctx, `INSERT INTO ds_handshake(channel, kind, epoch, recipient, sender, blob) VALUES(?, ?, ?, ?, ?, ?)`,
		channel, kind, epoch, recipient, sender, blob)
	return err
}

func listHandshake(ctx context.Context, db *sql.DB, channel, identity string, after int64) ([]dsBlob, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, kind, epoch, recipient, sender, blob FROM ds_handshake
		WHERE channel = ? AND id > ? AND (recipient = '' OR recipient = ?) ORDER BY id`, channel, after, identity)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []dsBlob
	for rows.Next() {
		var row dsBlob
		if err := rows.Scan(&row.ID, &row.Kind, &row.Epoch, &row.Recipient, &row.Sender, &row.Blob); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func insertMessage(ctx context.Context, db *sql.DB, channel string, epoch uint64, sender string, blob []byte) error {
	_, err := db.ExecContext(ctx, `INSERT INTO ds_messages(channel, epoch, sender, blob) VALUES(?, ?, ?, ?)`,
		channel, epoch, sender, blob)
	return err
}

func listMessages(ctx context.Context, db *sql.DB, channel string, after int64) ([]dsBlob, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, epoch, sender, blob FROM ds_messages WHERE channel = ? AND id > ? ORDER BY id`, channel, after)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []dsBlob
	for rows.Next() {
		var row dsBlob
		row.Kind = "application"
		if err := rows.Scan(&row.ID, &row.Epoch, &row.Sender, &row.Blob); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func memberOf(ch dsChannel, identity string) bool {
	for _, m := range ch.Members {
		if m.Identity == identity {
			return true
		}
	}
	return false
}

func publisherOf(ch dsChannel, identity string) bool {
	for _, p := range ch.Publishers {
		if p == identity {
			return true
		}
	}
	return false
}

func nextLeaf(ch dsChannel) uint32 {
	var max uint32
	for _, m := range ch.Members {
		if m.Leaf >= max {
			max = m.Leaf + 1
		}
	}
	return max
}

func dsDump(ctx context.Context, db *sql.DB) ([]byte, error) {
	tables := []string{"ds_key_packages", "ds_channels", "ds_handshake", "ds_messages"}
	var dump []byte
	for _, table := range tables {
		rows, err := db.QueryContext(ctx, "SELECT * FROM "+table)
		if err != nil {
			return nil, err
		}
		cols, err := rows.Columns()
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				_ = rows.Close()
				return nil, err
			}
			for _, v := range vals {
				switch x := v.(type) {
				case []byte:
					dump = append(dump, x...)
				case string:
					dump = append(dump, x...)
				default:
					dump = append(dump, []byte(fmt.Sprint(x))...)
				}
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}
	return dump, nil
}
