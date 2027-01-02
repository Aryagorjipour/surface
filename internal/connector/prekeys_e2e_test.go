package connector

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/Aryagorjipour/surface/pkg/mailboxclient"
	"github.com/Aryagorjipour/surface/pkg/session"
)

func TestOfflineX3DHMailboxRoundTrip(t *testing.T) {
	_, srv, cleanup := mountMailboxServer(t, time.Hour)
	defer cleanup()
	ctx := context.Background()
	root := t.TempDir()

	aliceID, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bobID, bobStore := testSessionIdentity(t)
	if err := bobStore.GenerateOneTimePreKeys(3); err != nil {
		t.Fatal(err)
	}

	aliceBox := openTestBox(t, filepath.Join(root, "alice-box"), "alice", srv.URL)
	bobBox := openTestBox(t, filepath.Join(root, "bob-box"), "bob", srv.URL)
	if err := aliceBox.Hold("bob", bobBox.Public().String()); err != nil {
		t.Fatal(err)
	}
	if err := bobBox.Hold("alice", aliceBox.Public().String()); err != nil {
		t.Fatal(err)
	}

	aliceClient := mustConnectorClient(t, srv.URL, aliceID, aliceBox)
	bobClient := mustConnectorClient(t, srv.URL, bobID, bobBox)
	if err := aliceClient.Register(ctx, "127.0.0.1:9001", "available"); err != nil {
		t.Fatal(err)
	}
	if err := bobClient.Register(ctx, "127.0.0.1:9002", "available"); err != nil {
		t.Fatal(err)
	}
	aliceTok, err := aliceClient.Session(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bobTok, err := bobClient.Session(ctx)
	if err != nil {
		t.Fatal(err)
	}
	aliceBox.SetSession(aliceTok, aliceClient.SessionExpiry())
	bobBox.SetSession(bobTok, bobClient.SessionExpiry())
	aliceBox.SetRemote(aliceClient.MailboxRemote(aliceBox.Public().String()))
	bobBox.SetRemote(bobClient.MailboxRemote(bobBox.Public().String()))

	bundle, opks, err := bobStore.PublishMaterial()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bobClient.PublishPreKeyBundle(ctx, bundle, opks); err != nil {
		t.Fatal(err)
	}

	fetched, err := aliceClient.FetchPreKeyBundle(ctx, bobClient.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if publicText(t, fetched.IdentityKey) != bobClient.PublicKey() {
		t.Fatal("fetched identity key mismatch")
	}
	initial, aliceR, err := session.InitiateX3DH(aliceID, fetched, session.X3DHOptions{FirstPlaintext: []byte("hello-offline")})
	if err != nil {
		t.Fatal(err)
	}
	follow, err := aliceR.Encrypt([]byte("follow-up"))
	if err != nil {
		t.Fatal(err)
	}
	rawInitial, err := session.EncodeInitial(initial)
	if err != nil {
		t.Fatal(err)
	}
	rawFollow, err := session.EncodeRatchet(follow)
	if err != nil {
		t.Fatal(err)
	}
	lineInitial, err := mailboxclient.EncodeSessionLine(rawInitial)
	if err != nil {
		t.Fatal(err)
	}
	lineFollow, err := mailboxclient.EncodeSessionLine(rawFollow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aliceBox.Leave(ctx, "bob", lineFollow); err != nil {
		t.Fatal(err)
	}
	if _, err := aliceBox.Leave(ctx, "bob", lineInitial); err != nil {
		t.Fatal(err)
	}

	var opened [][]byte
	var bobRatchet *session.Ratchet
	var pending []session.RatchetMessage
	if err := bobBox.Collect(ctx, func(d mailboxclient.Delivered) error {
		raw, ok, err := mailboxclient.DecodeSessionLine(d.Text)
		if err != nil || !ok {
			t.Fatalf("session line %v %v", ok, err)
		}
		kind, initialMsg, ratchetMsg, err := session.DecodeEnvelope(raw)
		if err != nil {
			t.Fatal(err)
		}
		if kind == session.EnvelopeInitial {
			plain, ratchet, err := session.RespondX3DH(bobStore, initialMsg, session.X3DHOptions{})
			if err != nil {
				t.Fatal(err)
			}
			opened = append(opened, plain)
			bobRatchet = ratchet
			return nil
		}
		pending = append(pending, ratchetMsg)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if bobRatchet == nil {
		if err := bobBox.Collect(ctx, func(mailboxclient.Delivered) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if bobRatchet == nil {
		t.Fatal("missing initial message")
	}
	for _, msg := range pending {
		plain, err := bobRatchet.Decrypt(msg)
		if err != nil {
			t.Fatal(err)
		}
		opened = append(opened, plain)
	}
	got := map[string]bool{}
	for _, plain := range opened {
		got[string(plain)] = true
	}
	if !got["hello-offline"] || !got["follow-up"] {
		t.Fatalf("opened %v", got)
	}
}

func mustConnectorClient(t *testing.T, base string, id *session.Identity, box *mailboxclient.Box) *connectorclient.Client {
	t.Helper()
	c, err := connectorclient.New(connectorclient.Config{
		BaseURL:   base,
		Identity:  id.PrivateKey(),
		JoinToken: testBearer,
		Mailbox:   box,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
