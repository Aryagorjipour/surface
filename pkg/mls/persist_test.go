package mls

import (
	"bytes"
	"testing"
)

func TestChannelPersistRoundTrip(t *testing.T) {
	alice := mustIdentity(t)
	bob := mustIdentity(t)
	aliceCh, _, err := CreateChannel(alice, ModeGroup, []byte("persist-1"))
	if err != nil {
		t.Fatal(err)
	}
	bobKP, err := NewKeyPackage(bob)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := bobKP.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	restoredKP, err := RestoreKeyPackage(bob, snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := aliceCh.Invite(restoredKP.Bytes()); err != nil {
		t.Fatal(err)
	}
	hs, err := aliceCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	bobCh, err := JoinChannel(bob, restoredKP, hs.Welcome)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := aliceCh.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := RestoreChannel(alice, raw)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := bobCh.Send([]byte("persist-hello"))
	if err != nil {
		t.Fatal(err)
	}
	got, sender, err := loaded.Receive(msg)
	if err != nil || string(got) != "persist-hello" || !bytes.Equal(sender, bob.PublicKey()) {
		t.Fatalf("recv %q %v", got, err)
	}
	if loaded.Epoch() != aliceCh.Epoch() {
		t.Fatalf("epoch %d", loaded.Epoch())
	}
	if len(loaded.Members()) != 2 {
		t.Fatalf("members %d", len(loaded.Members()))
	}
}
