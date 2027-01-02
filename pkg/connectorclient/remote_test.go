package connectorclient

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"

	"github.com/Aryagorjipour/surface/pkg/session"
)

func TestParseRemoteAddr(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := session.PublicText(priv.PublicKey())

	got, err := ParseRemoteAddr(pub + "@https://b.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if got.PubKey != pub || got.Origin != "https://b.example.com" {
		t.Fatalf("got %+v", got)
	}
	if got.Address() != pub+"@https://b.example.com" {
		t.Fatalf("address %s", got.Address())
	}

	got, err = ParseRemoteAddr(pub + "@http://127.0.0.1:8082")
	if err != nil || got.Origin != "http://127.0.0.1:8082" {
		t.Fatalf("loopback %+v %v", got, err)
	}

	got, err = ParseRemoteAddr(pub + "@HTTP://B.Example.COM")
	if err != nil || got.Origin != "http://b.example.com" {
		t.Fatalf("canonical %+v %v", got, err)
	}

	for _, bad := range []string{
		"",
		pub,
		"@" + "https://b.example.com",
		pub + "@",
		pub + "@ftp://b.example.com",
		pub + "@https://b.example.com/fed",
		"not-a-key@https://b.example.com",
		pub + "@https://user@b.example.com",
		pub + "@https://user:pass@b.example.com",
	} {
		if _, err := ParseRemoteAddr(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if _, err := NormalizeOrigin("https://user@b.example.com"); err == nil {
		t.Fatal("userinfo origin accepted")
	}
}
