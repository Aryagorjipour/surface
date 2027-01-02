package connector

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFileStoreMode0600(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "surface.db")
	key := make([]byte, 32)
	ctx := context.Background()

	store, err := Open(ctx, "file:"+dbPath, "", key)
	if err != nil {
		t.Fatal(err)
	}
	assertMode0600(t, dbPath)
	for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm", dbPath + "-journal"} {
		if _, err := os.Stat(sidecar); err == nil {
			assertMode0600(t, sidecar)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatal(err)
	}
	store, err = Open(ctx, "file:"+dbPath, "", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	assertMode0600(t, dbPath)
}

func assertMode0600(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%s mode %o", path, info.Mode().Perm())
	}
}
