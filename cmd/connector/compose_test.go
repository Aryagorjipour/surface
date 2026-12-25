package main

import (
	"os"
	"strings"
	"testing"
)

func TestComposeStack(t *testing.T) {
	raw, err := os.ReadFile("../../deployments/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"\n  cache:\n",
		"redis:7-alpine",
		"\"6379:6379\"",
		"redis-cli",
		"ping",
		"SURFACE_TURSO_URL: file:/app/data/surface.db",
		"SURFACE_TURSO_TOKEN: dev",
		"SURFACE_ENCRYPTION_KEY: ZGV2LXN1cmZhY2Uta2V5LWRldi1zdXJmYWNlLWtleSE=",
		"SURFACE_CONNECTOR_TOKEN: dev",
		"SURFACE_REDIS_ADDR: cache:6379",
		"SURFACE_REDIS_PASSWORD: dev-redis",
		"--requirepass",
		"dev-redis",
		"/app/connector --ready",
		"SURFACE_PUNCH_ADDR",
		":8081",
		"\"8081:8081/udp\"",
		"SURFACE_INSECURE",
		"\"true\"",
		"Local dev only",
		"SURFACE_SOURCE_ALLOWANCE",
		"\"240\"",
		"deployments/Dockerfile.connector",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("compose missing %q", want)
		}
	}
	if strings.Contains(text, "\"8081:8081\"") {
		t.Fatal("compose publishes punch as TCP")
	}
	if strings.Contains(text, "redis:6379") {
		t.Fatal("compose sets redis_addr to redis:6379")
	}
	if strings.Contains(text, "hashicorp/") || strings.Contains(text, "8200") {
		t.Fatal("compose still starts a secret-store service")
	}

	image, err := os.ReadFile("../../deployments/Dockerfile.connector")
	if err != nil {
		t.Fatal(err)
	}
	docker := string(image)
	if !strings.Contains(docker, "EXPOSE 8080") || !strings.Contains(docker, "EXPOSE 8081/udp") {
		t.Fatalf("Dockerfile expose:\n%s", docker)
	}
}
