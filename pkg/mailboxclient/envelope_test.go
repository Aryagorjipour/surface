package mailboxclient

import (
	"strings"
	"testing"
)

func TestSessionLineRoundTrip(t *testing.T) {
	line, err := EncodeSessionLine([]byte("envelope"))
	if err != nil {
		t.Fatal(err)
	}
	raw, ok, err := DecodeSessionLine(line)
	if err != nil || !ok || string(raw) != "envelope" {
		t.Fatalf("decode %q %v %v", raw, ok, err)
	}
	if _, ok, err := DecodeSessionLine("plain"); err != nil || ok {
		t.Fatalf("plain line treated as session %v %v", ok, err)
	}
}

func TestHybridPQEnvelopeFitsMailboxLine(t *testing.T) {
	if MaxPlain < 16<<10 {
		t.Fatalf("MaxPlain %d", MaxPlain)
	}
	raw := make([]byte, 1710)
	line, err := EncodeSessionLine(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(line) > MaxPlain {
		t.Fatalf("session line %d", len(line))
	}
	blob := make([]byte, 4000)
	wrapped, err := EncodeHybridMailboxLine(blob)
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := DecodeHybridMailboxLine(wrapped)
	if err != nil || !ok || len(got) != len(blob) {
		t.Fatalf("hybrid line %v %v %d", ok, err, len(got))
	}
	if _, err := ParseLine(strings.Repeat("x", MaxPlain)); err != nil {
		t.Fatal(err)
	}
}
