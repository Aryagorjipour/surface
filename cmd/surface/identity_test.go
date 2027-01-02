package main

import (
	"strings"
	"testing"
)

func TestPathLikeIdentityErrorNamesMyKey(t *testing.T) {
	_, _, err := loadSessionIdentity(func(string) (string, bool) { return "", false }, "../escape")
	if err == nil {
		t.Fatal("path-like my-key accepted")
	}
	msg := err.Error()
	if strings.Contains(msg, "SURFACE_IDENTITY_SEED") {
		t.Fatalf("path-like error named seed: %q", msg)
	}
	if !strings.Contains(msg, "my-key") {
		t.Fatalf("path-like error %q does not name my-key", msg)
	}

	_, _, err = loadSessionIdentity(func(k string) (string, bool) {
		if k == "SURFACE_IDENTITY_SEED" {
			return "not-valid-seed", true
		}
		return "", false
	}, "alice")
	if err == nil {
		t.Fatal("bad seed accepted")
	}
	if err.Error() != "SURFACE_IDENTITY_SEED" {
		t.Fatalf("seed error %q", err.Error())
	}
}
