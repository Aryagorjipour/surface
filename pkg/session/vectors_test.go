package session

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"testing"
)

func TestDeterministicSpecVectors(t *testing.T) {
	root := mustHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	dhOut := mustHex(t, "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	newRoot, chain, err := kdfRK(root, dhOut)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(newRoot) != vectorRKRoot {
		t.Fatalf("KDF_RK root %s", hex.EncodeToString(newRoot))
	}
	if hex.EncodeToString(chain) != vectorRKChain {
		t.Fatalf("KDF_RK chain %s", hex.EncodeToString(chain))
	}

	ck := mustHex(t, "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
	mk, next := kdfCK(ck)
	if hex.EncodeToString(mk) != vectorCKMessage {
		t.Fatalf("KDF_CK message %s", hex.EncodeToString(mk))
	}
	if hex.EncodeToString(next) != vectorCKNext {
		t.Fatalf("KDF_CK next %s", hex.EncodeToString(next))
	}

	alice, err := IdentityFromSeeds(bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x12}, 32))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := IdentityFromSeeds(bytes.Repeat([]byte{0x21}, 32), bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatal(err)
	}
	spk, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	opk, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x41}, 32))
	if err != nil {
		t.Fatal(err)
	}
	eph, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x51}, 32))
	if err != nil {
		t.Fatal(err)
	}
	dh1, err := alice.PrivateKey().ECDH(spk.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	dh2, err := eph.ECDH(bob.PrivateKey().PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	dh3, err := eph.ECDH(spk.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	dh4, err := eph.ECDH(opk.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	sk, err := deriveX3DHSecret(dh1, dh2, dh3, dh4, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(sk) != vectorX3DH {
		t.Fatalf("X3DH SK %s", hex.EncodeToString(sk))
	}
	skOPKless, err := deriveX3DHSecret(dh1, dh2, dh3, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(skOPKless) != vectorX3DHNoOPK {
		t.Fatalf("X3DH SK without OPK %s", hex.EncodeToString(skOPKless))
	}

	fp, err := SafetyNumber(alice.PublicKey(), bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if fp.Display != vectorSafetyDisplay {
		t.Fatalf("safety display %q", fp.Display)
	}
	if string(fp.QRPayload) != vectorSafetyQR {
		t.Fatalf("safety qr %q", fp.QRPayload)
	}
	swapped, err := SafetyNumber(bob.PublicKey(), alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if swapped.Display != fp.Display {
		t.Fatal("safety vector is not symmetric")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const (
	vectorRKRoot        = "aded7e4b76a41c89f27650f61857619aa7f161f1668dcc4019c4ec8a7f6a1528"
	vectorRKChain       = "370e9bf427a6fd73395e857b064dadf070442064596a30453d08e8a5ebb927f9"
	vectorCKMessage     = "01156abd78ef59f755f1e6945e5d1e2d7ddd1f1e5fe0a164b2f5fa8ad500bfba"
	vectorCKNext        = "f0bdefbbad3cf097dccb03f2c87159f7608e2480543eef7741c8f2e7f226e78f"
	vectorX3DH          = "88794ae1b418fbc86e9a3cbedc973b09feb33650c32f0039fd680864f6dfeaae"
	vectorX3DHNoOPK     = "6335fb99543c96177c31d1b10d1a2c293836f33d775a8633f9e95f63f18d8d97"
	vectorSafetyDisplay = "05466 34574 63879 49264 01009 17683 36049 27098 92754 52705 96144 67875"
	vectorSafetyQR      = "surface-safety-v1:aoMg6Pph-J4KLkxI9wmHmEducTDyLc0WkVS2cp3TyXgoVrG-7EBcGnkavdrSehxqg8GxUYU2kD4rtrpD"
)
