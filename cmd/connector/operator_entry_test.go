package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestOperatorEntry(t *testing.T) {
	justfile := readRepoFile(t, "../../justfile")
	readme := readRepoFile(t, "../../README.md")
	deploy := readRepoFile(t, "../../deployments/README.md")

	for _, want := range []string{
		"help:",
		"server-dev:",
		"server-stage:",
		"server-production:",
		"surface key",
		"go run ./cmd/surface",
		"http://127.0.0.1:8080",
		"127.0.0.1:9001",
		"docker compose up",
		"deployments/docker-compose.yml",
		"deployments/Dockerfile.connector",
		"SURFACE_TURSO_URL",
		"SURFACE_TURSO_TOKEN",
		"SURFACE_ENCRYPTION_KEY",
		"SURFACE_CONNECTOR_TOKEN",
		"optional network-join token",
		"SURFACE_REDIS=on|off",
		"local stack only",
		"-p 8081:8081/udp",
		"refuse_dev_secret SURFACE_CONNECTOR_TOKEN dev",
		"refuse_dev_secret SURFACE_TURSO_TOKEN dev",
		"refuse_dev_secret SURFACE_REDIS_PASSWORD dev-redis",
		"refuse_dev_secret SURFACE_ENCRYPTION_KEY ZGV2LXN1cmZhY2Uta2V5LWRldi1zdXJmYWNlLWtleSE=",
		"is a local-stack value",
	} {
		if !strings.Contains(justfile, want) {
			t.Fatalf("justfile missing %q", want)
		}
	}
	for _, banned := range []string{
		"connector_token=dev",
		"-p 8081:8081 ",
		"go build",
	} {
		if strings.Contains(justfile, banned) {
			t.Fatalf("justfile contains %q", banned)
		}
	}
	if !strings.Contains(readme, "just help") {
		t.Fatal("readme does not point at just help")
	}
	for _, banned := range []string{
		"docker compose up",
		"go run ./cmd/surface",
		"SURFACE_CONNECTOR_TOKEN=dev surface",
	} {
		if strings.Contains(readme, banned) {
			t.Fatalf("readme gives a second run command %q", banned)
		}
	}

	for _, want := range []string{
		"server-dev",
		"server-stage",
		"server-production",
		"just surface",
		"SURFACE_TURSO_URL",
		"SURFACE_TURSO_TOKEN",
		"SURFACE_ENCRYPTION_KEY",
		"SURFACE_CONNECTOR_TOKEN",
		"local stack only",
		"go run ./cmd/surface",
		"before a container starts",
		"8081:8081/udp",
		"SURFACE_INSECURE",
	} {
		if !strings.Contains(deploy, want) {
			t.Fatalf("deployment doc missing %q", want)
		}
	}
	if strings.Contains(deploy, "ZGV2LXN1cmZhY2Uta2V5LWRldi1zdXJmYWNlLWtleSE=") {
		t.Fatal("deployment doc prints the encryption key")
	}
	if strings.Contains(deploy, "does not publish that UDP port") || strings.Contains(deploy, "`8081:8081` as TCP") {
		t.Fatal("deployment doc still says punch is unpublished")
	}
}

func TestStageRejectsDevSecrets(t *testing.T) {
	if _, err := exec.LookPath("just"); err != nil {
		t.Skip("just is not installed")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	base := map[string]string{
		"SURFACE_TURSO_URL":       "libsql://example",
		"SURFACE_TURSO_TOKEN":     "stage-turso",
		"SURFACE_ENCRYPTION_KEY":  "c3RhZ2Utc3VyZmFjZS1rZXktc3RhZ2Utc3VyZmFjZS1rZXkh",
		"SURFACE_CONNECTOR_TOKEN": "stage-token",
	}
	cases := []struct {
		name string
		key  string
		val  string
	}{
		{"connector token", "SURFACE_CONNECTOR_TOKEN", "dev"},
		{"turso token", "SURFACE_TURSO_TOKEN", "dev"},
		{"redis password", "SURFACE_REDIS_PASSWORD", "dev-redis"},
		{"encryption key", "SURFACE_ENCRYPTION_KEY", "ZGV2LXN1cmZhY2Uta2V5LWRldi1zdXJmYWNlLWtleSE="},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := cloneEnv(base)
			env[tc.key] = tc.val
			cmd := exec.Command("just", "server-stage")
			cmd.Dir = root
			cmd.Env = envList(env)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("stage accepted a local-stack value: %s", out)
			}
			text := string(out)
			if !strings.Contains(text, tc.key) || !strings.Contains(text, "local-stack value") {
				t.Fatalf("error %q", text)
			}
			if strings.Contains(text, "dev-redis") || strings.Contains(text, "ZGV2LXN1cmZhY2Uta2V5LWRldi1zdXJmYWNlLWtleSE=") {
				t.Fatalf("error printed a secret: %q", text)
			}
		})
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("dev\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := cloneEnv(base)
	delete(env, "SURFACE_CONNECTOR_TOKEN")
	env["SURFACE_CONNECTOR_TOKEN_FILE"] = path
	cmd := exec.Command("just", "server-production")
	cmd.Dir = root
	cmd.Env = envList(env)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("production accepted a local-stack file value: %s", out)
	}
	if !strings.Contains(string(out), "SURFACE_CONNECTOR_TOKEN") {
		t.Fatalf("file error %q", out)
	}
}

func cloneEnv(extra map[string]string) map[string]string {
	out := map[string]string{}
	for _, pair := range os.Environ() {
		name, value, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(name, "SURFACE_") {
			continue
		}
		out[name] = value
	}
	for name, value := range extra {
		out[name] = value
	}
	return out
}

func envList(env map[string]string) []string {
	out := make([]string, 0, len(env))
	for name, value := range env {
		out = append(out, name+"="+value)
	}
	return out
}

func readRepoFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
