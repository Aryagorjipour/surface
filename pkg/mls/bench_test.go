package mls

import (
	"fmt"
	"testing"

	"github.com/Aryagorjipour/surface/pkg/session"
)

func BenchmarkMLSChannel250Members(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := runChannel250(b); err != nil {
			b.Fatal(err)
		}
	}
}

func runChannel250(b *testing.B) error {
	b.Helper()
	ids := make([]*session.Identity, 250)
	kps := make([]*KeyPackage, 250)
	for i := 0; i < 250; i++ {
		id, err := session.GenerateIdentity()
		if err != nil {
			return err
		}
		ids[i] = id
		kp, err := NewKeyPackage(id)
		if err != nil {
			return err
		}
		kps[i] = kp
	}
	owner, _, err := CreateChannel(ids[0], ModeGroup, []byte("bench-250"))
	if err != nil {
		return err
	}
	for i := 1; i < 250; i++ {
		if err := owner.Invite(kps[i].Bytes()); err != nil {
			return fmt.Errorf("invite %d: %w", i, err)
		}
	}
	hs, err := owner.Commit()
	if err != nil {
		return err
	}
	members := make([]*Channel, 250)
	members[0] = owner
	for i := 1; i < 250; i++ {
		ch, err := JoinChannel(ids[i], kps[i], hs.Welcome)
		if err != nil {
			return fmt.Errorf("join %d: %w", i, err)
		}
		members[i] = ch
	}
	msg, err := owner.Send([]byte("bench-250-message"))
	if err != nil {
		return err
	}
	for i := 1; i < 250; i++ {
		got, _, err := members[i].Receive(msg)
		if err != nil {
			return fmt.Errorf("recv %d: %w", i, err)
		}
		if string(got) != "bench-250-message" {
			return fmt.Errorf("recv %d plaintext", i)
		}
	}
	if err := owner.Remove(ids[249].PublicKey()); err != nil {
		return err
	}
	rm, err := owner.Commit()
	if err != nil {
		return err
	}
	for i := 1; i < 249; i++ {
		if err := members[i].ApplyCommit(rm.Commit); err != nil {
			return fmt.Errorf("apply remove %d: %w", i, err)
		}
	}
	if err := members[249].ApplyCommit(rm.Commit); err != ErrRemoved {
		return fmt.Errorf("removed apply %v", err)
	}
	return nil
}
