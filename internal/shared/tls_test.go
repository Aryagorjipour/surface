package shared

import (
	"strings"
	"testing"
)

func TestListenLoopback(t *testing.T) {
	loopback := []string{
		"127.0.0.1:8080",
		"127.0.0.1:0",
		"[::1]:8080",
		"localhost:9001",
		"LOCALHOST:1",
	}
	for _, addr := range loopback {
		if !ListenLoopback(addr) {
			t.Fatalf("loopback %s", addr)
		}
	}
	public := []string{
		":8080",
		"0.0.0.0:8080",
		"[::]:8080",
		"192.0.2.10:9001",
		"example.com:8080",
		"127.0.0.1",
		"",
	}
	for _, addr := range public {
		if ListenLoopback(addr) {
			t.Fatalf("non-loopback %s", addr)
		}
	}
}

func TestRequireListenTLS(t *testing.T) {
	if err := RequireListenTLS("127.0.0.1:8080", CertPair{}, false); err != nil {
		t.Fatal(err)
	}
	if err := RequireListenTLS("[::1]:9001", CertPair{}, false); err != nil {
		t.Fatal(err)
	}
	if err := RequireListenTLS("localhost:1", CertPair{}, false); err != nil {
		t.Fatal(err)
	}
	err := RequireListenTLS(":8080", CertPair{}, false)
	if err == nil || !strings.Contains(err.Error(), ":8080") || !strings.Contains(err.Error(), "--insecure") {
		t.Fatalf("public cleartext: %v", err)
	}
	err = RequireListenTLS("0.0.0.0:8080", CertPair{}, false)
	if err == nil {
		t.Fatal("0.0.0.0 without TLS was allowed")
	}
	if err := RequireListenTLS("0.0.0.0:8080", CertPair{}, true); err != nil {
		t.Fatal(err)
	}
	if err := RequireListenTLS(":8080", CertPair{Cert: "cert.pem", Key: "key.pem"}, false); err != nil {
		t.Fatal(err)
	}
}

func TestParseBoolSetting(t *testing.T) {
	for _, raw := range []string{"1", "true", "TRUE", "t"} {
		got, err := ParseBoolSetting("SURFACE_INSECURE", raw)
		if err != nil || !got {
			t.Fatalf("%q: %v %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "0", "false", "f"} {
		got, err := ParseBoolSetting("SURFACE_INSECURE", raw)
		if err != nil || got {
			t.Fatalf("%q: %v %v", raw, got, err)
		}
	}
	_, err := ParseBoolSetting("SURFACE_INSECURE", "maybe")
	if err == nil || !strings.Contains(err.Error(), "SURFACE_INSECURE") || strings.Contains(err.Error(), "maybe") {
		t.Fatalf("invalid: %v", err)
	}
}
