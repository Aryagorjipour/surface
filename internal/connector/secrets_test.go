package connector

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadFromEnv(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	env := requiredSecrets(key)
	env["SURFACE_REDIS_ADDR"] = "cache:6379"
	env["SURFACE_REDIS_PASSWORD"] = "redis-secret"
	got, err := Load(mapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if got.TursoURL != "libsql://example" || got.TursoToken != "turso-token-sentinel" {
		t.Fatalf("turso %+v", got)
	}
	if got.ConnectorToken != "deploy-credential" || len(got.EncryptionKey) != 32 {
		t.Fatalf("parsed %+v", got)
	}
	if got.RedisAddr != "cache:6379" || got.RedisPassword != "redis-secret" {
		t.Fatalf("redis %+v", got)
	}
}

func TestLoadFromFileVariants(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	dir := t.TempDir()
	env := map[string]string{}
	for name, value := range requiredSecrets(key) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("  "+value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		env[name+"_FILE"] = "  " + path + "  "
	}
	got, err := Load(mapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if got.TursoURL != "libsql://example" || got.TursoToken != "turso-token-sentinel" || got.ConnectorToken != "deploy-credential" || len(got.EncryptionKey) != 32 {
		t.Fatalf("parsed %+v", got)
	}
	if got.RedisAddr != "" || got.RedisPassword != "" {
		t.Fatalf("optional redis %+v", got)
	}
}

func TestLoadMissingRequiredSecrets(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	const tursoToken = "turso-token-sentinel"
	for _, missing := range []string{
		"SURFACE_TURSO_URL",
		"SURFACE_TURSO_TOKEN",
		"SURFACE_ENCRYPTION_KEY",
	} {
		env := requiredSecrets(key)
		delete(env, missing)
		_, err := Load(mapLookup(env))
		if err == nil || !strings.Contains(err.Error(), missing) {
			t.Fatalf("%s: %v", missing, err)
		}
		if strings.Contains(err.Error(), tursoToken) || strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "deploy-credential") {
			t.Fatalf("%s leaked a secret: %v", missing, err)
		}
	}

	env := requiredSecrets(key)
	delete(env, "SURFACE_CONNECTOR_TOKEN")
	got, err := Load(mapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if got.ConnectorToken != "" {
		t.Fatalf("omitted join token: %q", got.ConnectorToken)
	}

	env["SURFACE_CONNECTOR_TOKEN"] = "  "
	got, err = Load(mapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if got.ConnectorToken != "" {
		t.Fatalf("blank join token: %q", got.ConnectorToken)
	}
}

func TestLoadFileTursoStillRequiresToken(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	env := requiredSecrets(key)
	env["SURFACE_TURSO_URL"] = "file:/tmp/surface.db"
	delete(env, "SURFACE_TURSO_TOKEN")
	_, err := Load(mapLookup(env))
	if err == nil || !strings.Contains(err.Error(), "SURFACE_TURSO_TOKEN") {
		t.Fatalf("file db without token: %v", err)
	}
}

func TestLoadRejectsInvalidEncryptionKey(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	env := requiredSecrets(key)
	env["SURFACE_ENCRYPTION_KEY"] = "not-a-32-byte-key"
	_, err := Load(mapLookup(env))
	if err == nil || !strings.Contains(err.Error(), "SURFACE_ENCRYPTION_KEY") || strings.Contains(err.Error(), "not-a-32-byte-key") {
		t.Fatalf("bad key: %v", err)
	}

	env["SURFACE_ENCRYPTION_KEY"] = base64.StdEncoding.EncodeToString([]byte("short"))
	_, err = Load(mapLookup(env))
	if err == nil || !strings.Contains(err.Error(), "SURFACE_ENCRYPTION_KEY") {
		t.Fatalf("short key: %v", err)
	}
}

func TestLoadSecretConflictsAndFileErrors(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	env := requiredSecrets(key)
	env["SURFACE_CONNECTOR_TOKEN_FILE"] = path
	_, err := Load(mapLookup(env))
	if err == nil || !strings.Contains(err.Error(), "SURFACE_CONNECTOR_TOKEN") || !strings.Contains(err.Error(), "SURFACE_CONNECTOR_TOKEN_FILE") {
		t.Fatalf("conflict: %v", err)
	}
	if strings.Contains(err.Error(), "deploy-credential") || strings.Contains(err.Error(), "from-file") {
		t.Fatalf("conflict leaked a secret: %v", err)
	}

	env = requiredSecrets(key)
	delete(env, "SURFACE_CONNECTOR_TOKEN")
	env["SURFACE_CONNECTOR_TOKEN_FILE"] = filepath.Join(dir, "missing")
	_, err = Load(mapLookup(env))
	if err == nil || !strings.Contains(err.Error(), "SURFACE_CONNECTOR_TOKEN_FILE") {
		t.Fatalf("missing file: %v", err)
	}

	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env["SURFACE_CONNECTOR_TOKEN_FILE"] = empty
	got, err := Load(mapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if got.ConnectorToken != "" {
		t.Fatalf("empty join token file: %q", got.ConnectorToken)
	}

	env = requiredSecrets(key)
	env["SURFACE_CONNECTOR_TOKEN"] = ""
	env["SURFACE_CONNECTOR_TOKEN_FILE"] = path
	got, err = Load(mapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if got.ConnectorToken != "from-file" {
		t.Fatalf("empty env should use file, got %q", got.ConnectorToken)
	}
}

func requiredSecrets(key string) map[string]string {
	return map[string]string{
		"SURFACE_TURSO_URL":       "libsql://example",
		"SURFACE_TURSO_TOKEN":     "turso-token-sentinel",
		"SURFACE_ENCRYPTION_KEY":  key,
		"SURFACE_CONNECTOR_TOKEN": "deploy-credential",
	}
}

func mapLookup(env map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := env[name]
		return v, ok
	}
}
