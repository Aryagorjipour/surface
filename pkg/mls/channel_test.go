package mls

import (
	"bytes"
	"testing"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/thomas-vilte/mls-go/framing"
)

func TestGroupJoinRemove(t *testing.T) {
	alice := mustIdentity(t)
	bob := mustIdentity(t)
	carol := mustIdentity(t)
	dave := mustIdentity(t)

	aliceCh, _, err := CreateChannel(alice, ModeGroup, []byte("channel-group-1"))
	if err != nil {
		t.Fatal(err)
	}
	bobKP, err := NewKeyPackage(bob)
	if err != nil {
		t.Fatal(err)
	}
	carolKP, err := NewKeyPackage(carol)
	if err != nil {
		t.Fatal(err)
	}
	if err := aliceCh.Invite(bobKP.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := aliceCh.Invite(carolKP.Bytes()); err != nil {
		t.Fatal(err)
	}
	hs, err := aliceCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if len(hs.Welcome) == 0 || len(hs.Commit) == 0 {
		t.Fatal("missing handshake")
	}
	bobCh, err := JoinChannel(bob, bobKP, hs.Welcome)
	if err != nil {
		t.Fatal(err)
	}
	carolCh, err := JoinChannel(carol, carolKP, hs.Welcome)
	if err != nil {
		t.Fatal(err)
	}

	daveKP, err := NewKeyPackage(dave)
	if err != nil {
		t.Fatal(err)
	}
	if err := aliceCh.Invite(daveKP.Bytes()); err != nil {
		t.Fatal(err)
	}
	hs, err = aliceCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if err := bobCh.ApplyCommit(hs.Commit); err != nil {
		t.Fatal(err)
	}
	if err := carolCh.ApplyCommit(hs.Commit); err != nil {
		t.Fatal(err)
	}
	daveCh, err := JoinChannel(dave, daveKP, hs.Welcome)
	if err != nil {
		t.Fatal(err)
	}

	msg, err := daveCh.Send([]byte("hello-from-dave"))
	if err != nil {
		t.Fatal(err)
	}
	got, sender, err := aliceCh.Receive(msg)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello-from-dave" || !bytes.Equal(sender, dave.PublicKey()) {
		t.Fatalf("got %q sender %x", got, sender)
	}

	if err := aliceCh.Remove(bob.PublicKey()); err != nil {
		t.Fatal(err)
	}
	hs, err = aliceCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if err := carolCh.ApplyCommit(hs.Commit); err != nil {
		t.Fatal(err)
	}
	if err := daveCh.ApplyCommit(hs.Commit); err != nil {
		t.Fatal(err)
	}
	if err := bobCh.ApplyCommit(hs.Commit); err != ErrRemoved {
		t.Fatalf("bob apply %v", err)
	}

	after, err := aliceCh.Send([]byte("after-remove"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bobCh.Receive(after); err == nil {
		t.Fatal("removed member decrypted")
	}
	got, _, err = carolCh.Receive(after)
	if err != nil || string(got) != "after-remove" {
		t.Fatalf("carol %q %v", got, err)
	}
}

func TestApplyCommitRejectsNonAdmin(t *testing.T) {
	admin := mustIdentity(t)
	member := mustIdentity(t)
	adminCh, _, err := CreateChannel(admin, ModeGroup, []byte("channel-admin-1"))
	if err != nil {
		t.Fatal(err)
	}
	memberKP, err := NewKeyPackage(member)
	if err != nil {
		t.Fatal(err)
	}
	if err := adminCh.Invite(memberKP.Bytes()); err != nil {
		t.Fatal(err)
	}
	hs, err := adminCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	memberCh, err := JoinChannel(member, memberKP, hs.Welcome)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := forceCommit(memberCh)
	if err != nil {
		t.Fatal(err)
	}
	if err := adminCh.ApplyCommit(raw); err != ErrNotAdmin {
		t.Fatalf("non-admin commit %v", err)
	}
	if adminCh.Epoch() != hs.Epoch {
		t.Fatalf("epoch moved to %d", adminCh.Epoch())
	}
}

func TestBroadcastPublisherAndDemotion(t *testing.T) {
	owner := mustIdentity(t)
	publisher := mustIdentity(t)
	subscriber := mustIdentity(t)

	ownerCh, _, err := CreateChannel(owner, ModeBroadcast, []byte("channel-broadcast-1"))
	if err != nil {
		t.Fatal(err)
	}
	pubKP, err := NewKeyPackage(publisher)
	if err != nil {
		t.Fatal(err)
	}
	subKP, err := NewKeyPackage(subscriber)
	if err != nil {
		t.Fatal(err)
	}
	if err := ownerCh.Invite(pubKP.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := ownerCh.Invite(subKP.Bytes()); err != nil {
		t.Fatal(err)
	}
	hs, err := ownerCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	pubCh, err := JoinChannel(publisher, pubKP, hs.Welcome)
	if err != nil {
		t.Fatal(err)
	}
	subCh, err := JoinChannel(subscriber, subKP, hs.Welcome)
	if err != nil {
		t.Fatal(err)
	}

	if err := ownerCh.SetPublishers([][]byte{owner.PublicKey(), publisher.PublicKey()}); err != nil {
		t.Fatal(err)
	}
	hs, err = ownerCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if err := pubCh.ApplyCommit(hs.Commit); err != nil {
		t.Fatal(err)
	}
	if err := subCh.ApplyCommit(hs.Commit); err != nil {
		t.Fatal(err)
	}

	if _, err := subCh.Send([]byte("subscriber-should-fail")); err != ErrNotPublisher {
		t.Fatalf("subscriber send %v", err)
	}

	// A subscriber can still produce MLS ciphertext with the group keys if the
	// local Send guard is bypassed. Receivers must drop that message.
	forced, err := forceSend(subCh, []byte("subscriber-forced"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ownerCh.Receive(forced); err != ErrNotPublisher {
		t.Fatalf("owner accepted subscriber %v", err)
	}
	if _, _, err := pubCh.Receive(forced); err != ErrNotPublisher {
		t.Fatalf("publisher accepted subscriber %v", err)
	}

	okMsg, err := pubCh.Send([]byte("publisher-ok"))
	if err != nil {
		t.Fatal(err)
	}
	got, sender, err := ownerCh.Receive(okMsg)
	if err != nil || string(got) != "publisher-ok" || !bytes.Equal(sender, publisher.PublicKey()) {
		t.Fatalf("publisher message %q %v", got, err)
	}
	got, _, err = subCh.Receive(okMsg)
	if err != nil || string(got) != "publisher-ok" {
		t.Fatalf("subscriber display %q %v", got, err)
	}

	if err := ownerCh.SetPublishers([][]byte{owner.PublicKey()}); err != nil {
		t.Fatal(err)
	}
	hs, err = ownerCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if err := pubCh.ApplyCommit(hs.Commit); err != nil {
		t.Fatal(err)
	}
	if err := subCh.ApplyCommit(hs.Commit); err != nil {
		t.Fatal(err)
	}
	if _, err := pubCh.Send([]byte("after-demote")); err != ErrNotPublisher {
		t.Fatalf("demoted send %v", err)
	}
	later, err := forceSend(pubCh, []byte("demoted-forced"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ownerCh.Receive(later); err != ErrNotPublisher {
		t.Fatalf("demoted message displayed %v", err)
	}
	if _, _, err := subCh.Receive(later); err != ErrNotPublisher {
		t.Fatalf("subscriber displayed demoted %v", err)
	}
}

func TestKeyPackageBindsIdentity(t *testing.T) {
	id := mustIdentity(t)
	kp, err := NewKeyPackage(id)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kp.Identity(), id.PublicKey()) {
		t.Fatal("identity mismatch")
	}
	parsed, err := ParseKeyPackage(kp.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.LeafNode.SignatureKeyBytes, id.SignPublicKey()) {
		t.Fatal("signature key mismatch")
	}
	if _, err := Inspect([]byte("hello plaintext")); err != ErrPlaintext {
		t.Fatalf("plaintext inspect %v", err)
	}
}

func mustIdentity(t *testing.T) *session.Identity {
	t.Helper()
	id, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func forceSend(ch *Channel, plaintext []byte) ([]byte, error) {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	pm, err := ch.group.SendMessage(plaintext, ch.sig)
	if err != nil {
		return nil, err
	}
	return wrapPrivate(pm), nil
}

func forceCommit(ch *Channel) ([]byte, error) {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	sc, err := ch.group.Commit(ch.sig, ch.sigPub, nil)
	if err != nil {
		return nil, err
	}
	return wrapPublic(&framing.PublicMessage{
		Content:       sc.AuthenticatedContent().Content,
		Auth:          sc.AuthenticatedContent().Auth,
		MembershipTag: sc.MembershipTag(),
	}), nil
}
