package connector

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Aryagorjipour/surface/internal/relay"
	"github.com/Aryagorjipour/surface/pkg/mls"
	"github.com/Aryagorjipour/surface/pkg/session"
)

func TestDSDisabledAndGated(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.DiscardHandler))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)
	token := mintTestSession(mux, testPeerKey("ds-user"))

	rec := callMuxSession(mux, http.MethodPost, "/ds/channels", `{"id":"c1","mode":"group"}`, "", testBearer, token)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled %d %s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(dsDisabled)) {
		t.Fatalf("body %s", rec.Body.String())
	}

	h.SetChannels(ChannelsConfig{Enabled: true, Policy: relay.PolicyPaidOnly, Entitlements: relay.NewMemoryEntitlementStore()})
	rec = callMuxSession(mux, http.MethodPost, "/ds/channels", `{"id":"c1","mode":"group"}`, "", testBearer, token)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unentitled %d %s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(dsNotEntitled)) {
		t.Fatalf("body %s", rec.Body.String())
	}
}

func TestDSRejectsPlaintextAndStoresCiphertext(t *testing.T) {
	env := newDSEnv(t)
	alice := env.member(t, "alice")
	rec := env.call(t, alice, http.MethodPost, "/ds/channels", map[string]any{"id": "plain-ch", "mode": "group"})
	if rec.Code != http.StatusOK {
		t.Fatalf("create %d %s", rec.Code, rec.Body.String())
	}
	plain := base64.RawURLEncoding.EncodeToString([]byte("known-plaintext-s07-secret"))
	rec = env.call(t, alice, http.MethodPost, "/ds/channels/plain-ch/messages", map[string]string{"blob": plain})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("plaintext %d %s", rec.Code, rec.Body.String())
	}

	ch, kp, err := mls.CreateChannel(alice.id, mls.ModeGroup, []byte("plain-ch"))
	if err != nil {
		t.Fatal(err)
	}
	_ = kp
	msg, err := ch.Send([]byte("known-plaintext-s07-secret"))
	if err != nil {
		t.Fatal(err)
	}
	rec = env.call(t, alice, http.MethodPost, "/ds/channels/plain-ch/messages", map[string]string{"blob": base64.RawURLEncoding.EncodeToString(msg)})
	if rec.Code != http.StatusOK {
		t.Fatalf("cipher %d %s", rec.Code, rec.Body.String())
	}
	dump, err := dsDump(context.Background(), env.store.db)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(dump, []byte("known-plaintext-s07-secret")) {
		t.Fatal("plaintext persisted")
	}
}

func TestDSConcurrentCommitSerialization(t *testing.T) {
	env := newDSEnv(t)
	alice := env.member(t, "race-alice")
	rec := env.call(t, alice, http.MethodPost, "/ds/channels", map[string]any{"id": "race-ch", "mode": "group"})
	if rec.Code != http.StatusOK {
		t.Fatalf("create %d %s", rec.Code, rec.Body.String())
	}

	first, _, err := mls.CreateChannel(alice.id, mls.ModeGroup, []byte("race-ch"))
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := mls.CreateChannel(alice.id, mls.ModeGroup, []byte("race-ch"))
	if err != nil {
		t.Fatal(err)
	}
	hs1, err := first.Commit()
	if err != nil {
		t.Fatal(err)
	}
	hs2, err := second.Commit()
	if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	results := make(chan int, 2)
	upload := func(commit []byte) {
		<-start
		rec := env.call(t, alice, http.MethodPost, "/ds/channels/race-ch/handshake", map[string]string{
			"blob": base64.RawURLEncoding.EncodeToString(commit),
		})
		results <- rec.Code
	}
	go upload(hs1.Commit)
	go upload(hs2.Commit)
	close(start)
	codes := []int{<-results, <-results}
	ok, conflict := 0, 0
	for _, code := range codes {
		switch code {
		case http.StatusOK:
			ok++
		case http.StatusConflict:
			conflict++
		default:
			t.Fatalf("unexpected status %d", code)
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("want one success and one 409, got %v", codes)
	}
}

func TestDSBroadcastUploadCheck(t *testing.T) {
	env := newDSEnv(t)
	owner := env.member(t, "owner")
	sub := env.member(t, "sub")
	rec := env.call(t, owner, http.MethodPost, "/ds/channels", map[string]any{
		"id": "bcast", "mode": "broadcast", "publishers": []string{owner.pub},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create %d %s", rec.Code, rec.Body.String())
	}

	ownerCh, _, err := mls.CreateChannel(owner.id, mls.ModeBroadcast, []byte("bcast"))
	if err != nil {
		t.Fatal(err)
	}
	subKP, err := mls.NewKeyPackage(sub.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := ownerCh.Invite(subKP.Bytes()); err != nil {
		t.Fatal(err)
	}
	hs, err := ownerCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	rec = env.call(t, owner, http.MethodPost, "/ds/channels/bcast/handshake", map[string]string{
		"blob": base64.RawURLEncoding.EncodeToString(hs.Commit),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("commit %d %s", rec.Code, rec.Body.String())
	}
	rec = env.call(t, owner, http.MethodPost, "/ds/channels/bcast/handshake", map[string]string{
		"blob": base64.RawURLEncoding.EncodeToString(hs.Welcome), "recipient": sub.pub,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("welcome %d %s", rec.Code, rec.Body.String())
	}

	if _, err := mls.JoinChannel(sub.id, subKP, hs.Welcome); err != nil {
		t.Fatal(err)
	}
	// The DS authenticates the uploader and does not decrypt. A subscriber
	// upload is refused even when the blob is a well-formed application message.
	ownerMsg, err := ownerCh.Send([]byte("publisher-upload"))
	if err != nil {
		t.Fatal(err)
	}
	rec = env.call(t, sub, http.MethodPost, "/ds/channels/bcast/messages", map[string]string{
		"blob": base64.RawURLEncoding.EncodeToString(ownerMsg),
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("subscriber upload %d %s", rec.Code, rec.Body.String())
	}

	rec = env.call(t, owner, http.MethodPost, "/ds/channels/bcast/messages", map[string]string{
		"blob": base64.RawURLEncoding.EncodeToString(ownerMsg),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("publisher upload %d %s", rec.Code, rec.Body.String())
	}
}

func TestDSE2EJoinRemoveBroadcast(t *testing.T) {
	env := newDSEnv(t)
	alice := env.member(t, "e2e-alice")
	bob := env.member(t, "e2e-bob")
	carol := env.member(t, "e2e-carol")
	dave := env.member(t, "e2e-dave")

	for _, m := range []*dsMemberClient{alice, bob, carol, dave} {
		kp, err := mls.NewKeyPackage(m.id)
		if err != nil {
			t.Fatal(err)
		}
		m.kp = kp
		rec := env.call(t, m, http.MethodPut, "/ds/key-packages", map[string]string{"blob": base64.RawURLEncoding.EncodeToString(kp.Bytes())})
		if rec.Code != http.StatusOK {
			t.Fatalf("kp %s %d %s", m.pub, rec.Code, rec.Body.String())
		}
	}

	aliceCh, aliceKP, err := mls.CreateChannel(alice.id, mls.ModeGroup, []byte("e2e-group"))
	if err != nil {
		t.Fatal(err)
	}
	alice.kp = aliceKP
	rec := env.call(t, alice, http.MethodPost, "/ds/channels", map[string]any{"id": "e2e-group", "mode": "group"})
	if rec.Code != http.StatusOK {
		t.Fatalf("create %d %s", rec.Code, rec.Body.String())
	}

	inviteFromDS(t, env, alice, aliceCh, bob)
	inviteFromDS(t, env, alice, aliceCh, carol)
	hs, err := aliceCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	uploadCommit(t, env, alice, "e2e-group", hs)
	uploadWelcome(t, env, alice, "e2e-group", hs.Welcome, bob.pub)
	uploadWelcome(t, env, alice, "e2e-group", hs.Welcome, carol.pub)

	bobCh := joinFromDS(t, env, bob, "e2e-group")
	carolCh := joinFromDS(t, env, carol, "e2e-group")

	inviteFromDS(t, env, alice, aliceCh, dave)
	hs, err = aliceCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	uploadCommit(t, env, alice, "e2e-group", hs)
	if err := bobCh.ApplyCommit(hs.Commit); err != nil {
		t.Fatal(err)
	}
	if err := carolCh.ApplyCommit(hs.Commit); err != nil {
		t.Fatal(err)
	}
	uploadWelcome(t, env, alice, "e2e-group", hs.Welcome, dave.pub)
	daveCh := joinFromDS(t, env, dave, "e2e-group")

	plain := "e2e-after-join"
	msg, err := daveCh.Send([]byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	rec = env.call(t, dave, http.MethodPost, "/ds/channels/e2e-group/messages", map[string]string{"blob": base64.RawURLEncoding.EncodeToString(msg)})
	if rec.Code != http.StatusOK {
		t.Fatalf("send %d %s", rec.Code, rec.Body.String())
	}
	got := fetchLastMessage(t, env, alice, "e2e-group")
	opened, sender, err := aliceCh.Receive(got)
	if err != nil || string(opened) != plain || !bytes.Equal(sender, dave.id.PublicKey()) {
		t.Fatalf("alice recv %q %v", opened, err)
	}

	if err := aliceCh.Remove(bob.id.PublicKey()); err != nil {
		t.Fatal(err)
	}
	hs, err = aliceCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	uploadCommit(t, env, alice, "e2e-group", hs)
	if err := carolCh.ApplyCommit(hs.Commit); err != nil {
		t.Fatal(err)
	}
	if err := daveCh.ApplyCommit(hs.Commit); err != nil {
		t.Fatal(err)
	}
	if err := bobCh.ApplyCommit(hs.Commit); err != mls.ErrRemoved {
		t.Fatalf("bob remove %v", err)
	}

	after, err := aliceCh.Send([]byte("e2e-after-remove"))
	if err != nil {
		t.Fatal(err)
	}
	rec = env.call(t, alice, http.MethodPost, "/ds/channels/e2e-group/messages", map[string]string{"blob": base64.RawURLEncoding.EncodeToString(after)})
	if rec.Code != http.StatusOK {
		t.Fatalf("after send %d %s", rec.Code, rec.Body.String())
	}
	if _, _, err := bobCh.Receive(after); err == nil {
		t.Fatal("removed member decrypted")
	}

	stale := env.call(t, alice, http.MethodPost, "/ds/channels/e2e-group/handshake", map[string]string{
		"blob": base64.RawURLEncoding.EncodeToString(hs.Commit),
	})
	if stale.Code != http.StatusConflict || !strings.Contains(stale.Body.String(), "stale commit epoch") {
		t.Fatalf("stale %d %s", stale.Code, stale.Body.String())
	}

	dump, err := dsDump(context.Background(), env.store.db)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{plain, "e2e-after-remove", "subscriber-upload"} {
		if bytes.Contains(dump, []byte(secret)) {
			t.Fatalf("plaintext %q persisted", secret)
		}
	}

	// Broadcast path over the same DS.
	ownerCh, _, err := mls.CreateChannel(alice.id, mls.ModeBroadcast, []byte("e2e-bcast"))
	if err != nil {
		t.Fatal(err)
	}
	rec = env.call(t, alice, http.MethodPost, "/ds/channels", map[string]any{
		"id": "e2e-bcast", "mode": "broadcast", "publishers": []string{alice.pub},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bcast create %d %s", rec.Code, rec.Body.String())
	}
	bobBroadcastKP, err := mls.NewKeyPackage(bob.id)
	if err != nil {
		t.Fatal(err)
	}
	bob.kp = bobBroadcastKP
	rec = env.call(t, bob, http.MethodPut, "/ds/key-packages", map[string]string{"blob": base64.RawURLEncoding.EncodeToString(bobBroadcastKP.Bytes())})
	if rec.Code != http.StatusOK {
		t.Fatalf("bcast kp %d %s", rec.Code, rec.Body.String())
	}
	if err := ownerCh.Invite(bobBroadcastKP.Bytes()); err != nil {
		t.Fatal(err)
	}
	hs, err = ownerCh.Commit()
	if err != nil {
		t.Fatal(err)
	}
	uploadCommit(t, env, alice, "e2e-bcast", hs)
	uploadWelcome(t, env, alice, "e2e-bcast", hs.Welcome, bob.pub)
	if _, err := mls.JoinChannel(bob.id, bobBroadcastKP, hs.Welcome); err != nil {
		t.Fatal(err)
	}
	ok, err := ownerCh.Send([]byte("yes"))
	if err != nil {
		t.Fatal(err)
	}
	rec = env.call(t, bob, http.MethodPost, "/ds/channels/e2e-bcast/messages", map[string]string{"blob": base64.RawURLEncoding.EncodeToString(ok)})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bcast sub %d %s", rec.Code, rec.Body.String())
	}
	rec = env.call(t, alice, http.MethodPost, "/ds/channels/e2e-bcast/messages", map[string]string{"blob": base64.RawURLEncoding.EncodeToString(ok)})
	if rec.Code != http.StatusOK {
		t.Fatalf("bcast pub %d %s", rec.Code, rec.Body.String())
	}
}

type dsEnv struct {
	store *Store
	mux   *http.ServeMux
	h     *Handlers
}

type dsMemberClient struct {
	id  *session.Identity
	pub string
	tok string
	kp  *mls.KeyPackage
}

func newDSEnv(t *testing.T) *dsEnv {
	t.Helper()
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.SetChannels(ChannelsConfig{Enabled: true, Policy: relay.PolicyOpen, Entitlements: relay.NewMemoryEntitlementStore()})
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)
	return &dsEnv{store: store, mux: mux, h: h}
}

func (e *dsEnv) member(t *testing.T, name string) *dsMemberClient {
	t.Helper()
	id, err := session.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub := session.PublicText(id.PrivateKey().PublicKey())
	return &dsMemberClient{id: id, pub: pub, tok: mintTestSession(e.mux, pub)}
}

func (e *dsEnv) call(t *testing.T, m *dsMemberClient, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw string
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		raw = string(b)
	}
	return callMuxSession(e.mux, method, path, raw, "", testBearer, m.tok)
}

func inviteFromDS(t *testing.T, env *dsEnv, admin *dsMemberClient, ch *mls.Channel, target *dsMemberClient) {
	t.Helper()
	rec := env.call(t, admin, http.MethodGet, "/ds/key-packages/"+target.pub, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("fetch kp %d %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Blob string `json:"blob"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(got.Blob)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.Invite(raw); err != nil {
		t.Fatal(err)
	}
}

func uploadCommit(t *testing.T, env *dsEnv, m *dsMemberClient, channel string, hs mls.Handshake) {
	t.Helper()
	rec := env.call(t, m, http.MethodPost, "/ds/channels/"+channel+"/handshake", map[string]string{
		"blob": base64.RawURLEncoding.EncodeToString(hs.Commit),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("commit upload %d %s", rec.Code, rec.Body.String())
	}
}

func uploadWelcome(t *testing.T, env *dsEnv, m *dsMemberClient, channel string, welcome []byte, recipient string) {
	t.Helper()
	rec := env.call(t, m, http.MethodPost, "/ds/channels/"+channel+"/handshake", map[string]string{
		"blob": base64.RawURLEncoding.EncodeToString(welcome), "recipient": recipient,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("welcome upload %d %s", rec.Code, rec.Body.String())
	}
}

func joinFromDS(t *testing.T, env *dsEnv, m *dsMemberClient, channel string) *mls.Channel {
	t.Helper()
	rec := env.call(t, m, http.MethodGet, "/ds/channels/"+channel+"/handshake", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("handshake %d %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Messages []struct {
			Kind      string `json:"kind"`
			Recipient string `json:"recipient"`
			Blob      string `json:"blob"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	for i := len(got.Messages) - 1; i >= 0; i-- {
		msg := got.Messages[i]
		if msg.Kind != string(mls.KindWelcome) || msg.Recipient != m.pub {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(msg.Blob)
		if err != nil {
			t.Fatal(err)
		}
		ch, err := mls.JoinChannel(m.id, m.kp, raw)
		if err != nil {
			t.Fatal(err)
		}
		return ch
	}
	t.Fatal("welcome missing")
	return nil
}

func fetchLastMessage(t *testing.T, env *dsEnv, m *dsMemberClient, channel string) []byte {
	t.Helper()
	rec := env.call(t, m, http.MethodGet, "/ds/channels/"+channel+"/messages", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("messages %d %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Messages []struct {
			Blob string `json:"blob"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if len(got.Messages) == 0 {
		t.Fatal("no messages")
	}
	raw, err := base64.RawURLEncoding.DecodeString(got.Messages[len(got.Messages)-1].Blob)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
