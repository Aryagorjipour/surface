package mailboxclient

import "testing"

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
