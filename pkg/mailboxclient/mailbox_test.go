package mailboxclient

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustPeer(t *testing.T, name string) PeerName {
	t.Helper()
	n, err := ParsePeer(name)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func mustLine(t *testing.T, text string) Line {
	t.Helper()
	ln, err := ParseLine(text)
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func mustID(t *testing.T) DropID {
	t.Helper()
	id, err := NewDropID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSealRoundTrip(t *testing.T) {
	alice, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	carol, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	from := mustPeer(t, "alice")
	to := Held{name: mustPeer(t, "bob"), key: bob.Public()}
	id := mustID(t)
	ct, err := seal(alice, from, to, id, mustLine(t, "meet at the dock"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct.raw, []byte("meet at the dock")) || bytes.Contains(ct.raw, []byte("alice")) {
		t.Fatal("plaintext in body")
	}
	opened, err := unseal(bob, Held{name: from, key: alice.Public()}, id, ct)
	if err != nil {
		t.Fatal(err)
	}
	if opened.From.String() != "alice" || opened.Text != "meet at the dock" || opened.ID != id {
		t.Fatalf("%+v", opened)
	}
	if _, err := unseal(carol, Held{name: from, key: alice.Public()}, id, ct); !errors.Is(err, ErrUnauth) {
		t.Fatalf("other identity: %v", err)
	}
	other := mustID(t)
	if _, err := unseal(bob, Held{name: from, key: alice.Public()}, other, ct); !errors.Is(err, ErrUnauth) {
		t.Fatalf("other id: %v", err)
	}
	flipped := RawCiphertext(ct.Bytes())
	flipped.raw[len(flipped.raw)-1] ^= 0xff
	if _, err := unseal(bob, Held{name: from, key: alice.Public()}, id, flipped); !errors.Is(err, ErrUnauth) {
		t.Fatalf("flipped: %v", err)
	}
	openedAlias, err := unseal(bob, Held{name: mustPeer(t, "ally"), key: alice.Public()}, id, ct)
	if err != nil {
		t.Fatalf("hold name: %v", err)
	}
	if openedAlias.From.String() != "ally" || openedAlias.Text != "meet at the dock" {
		t.Fatalf("hold name %+v", openedAlias)
	}
	if ct.raw[0] != versionByte {
		t.Fatalf("version %d", ct.raw[0])
	}
}

func TestSealAuthenticatesSender(t *testing.T) {
	alice, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mallory, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	from := mustPeer(t, "alice")
	to := Held{name: mustPeer(t, "bob"), key: bob.Public()}
	id := mustID(t)
	ct, err := seal(alice, from, to, id, mustLine(t, "meet at the dock"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := unseal(bob, Held{name: from, key: alice.Public()}, id, ct)
	if err != nil {
		t.Fatal(err)
	}
	if opened.From.String() != "alice" || opened.Text != "meet at the dock" || opened.ID != id {
		t.Fatalf("%+v", opened)
	}

	claimed := Held{name: from, key: alice.Public()}
	forgedStatic, err := forgeMailbox(t, mallory, alice.Public(), bob.Public(), from, id, "forged line", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unseal(bob, claimed, id, forgedStatic); !errors.Is(err, ErrUnauth) {
		t.Fatalf("forged with attacker static key: %v", err)
	}
	forgedEph, err := forgeMailbox(t, Identity{}, alice.Public(), bob.Public(), from, id, "forged line", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unseal(bob, claimed, id, forgedEph); !errors.Is(err, ErrUnauth) {
		t.Fatalf("forged without sender private key: %v", err)
	}
	if _, err := unseal(bob, Held{name: from, key: mallory.Public()}, id, ct); !errors.Is(err, ErrUnauth) {
		t.Fatalf("wrong sender key: %v", err)
	}
}

func TestSealRejectsOldVersion(t *testing.T) {
	alice, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	from := mustPeer(t, "alice")
	id := mustID(t)
	ct, err := seal(alice, from, Held{name: mustPeer(t, "bob"), key: bob.Public()}, id, mustLine(t, "meet at the dock"))
	if err != nil {
		t.Fatal(err)
	}
	held := Held{name: from, key: alice.Public()}
	for _, old := range []byte{0, 1, 3} {
		rewritten := RawCiphertext(ct.Bytes())
		rewritten.raw[0] = old
		if _, err := unseal(bob, held, id, rewritten); !errors.Is(err, ErrUnauth) {
			t.Fatalf("version %d: %v", old, err)
		}
		if _, ok := bodyFingerprint(rewritten); ok {
			t.Fatalf("version %d fingerprint accepted", old)
		}
	}
}

// forgeMailbox builds a version-2 blob that claims claimedPub's fingerprint.
// mixStatic uses forger's private key; otherwise the static secret is omitted.
func forgeMailbox(t *testing.T, forger Identity, claimedPub, recipPub RecipientKey, from PeerName, id DropID, text string, mixStatic bool) (Ciphertext, error) {
	t.Helper()
	name := []byte(from.s)
	plain := make([]byte, 2+len(name)+len(text))
	binary.BigEndian.PutUint16(plain[:2], uint16(len(name)))
	copy(plain[2:], name)
	copy(plain[2+len(name):], text)

	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Ciphertext{}, err
	}
	ephPub := eph.PublicKey().Bytes()
	ephShared, err := eph.ECDH(recipPub.pub)
	if err != nil {
		return Ciphertext{}, err
	}
	defer clear(ephShared)
	staticShared := make([]byte, pubLen)
	if mixStatic {
		staticShared, err = forger.priv.ECDH(recipPub.pub)
		if err != nil {
			return Ciphertext{}, err
		}
	}
	defer clear(staticShared)
	key, err := mailboxKey(ephShared, staticShared, ephPub, recipPub.pub.Bytes())
	if err != nil {
		return Ciphertext{}, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return Ciphertext{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Ciphertext{}, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := randRead(nonce); err != nil {
		return Ciphertext{}, err
	}
	fp := sha256.Sum256(claimedPub.pub.Bytes())
	aad := append(append([]byte{}, id.b[:]...), fp[:]...)
	sealed := gcm.Seal(nil, nonce, plain, aad)
	out := make([]byte, 0, headerLen+len(sealed))
	out = append(out, versionByte)
	out = append(out, fp[:]...)
	out = append(out, ephPub...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return Ciphertext{raw: out}, nil
}

func TestSealMaxPlain(t *testing.T) {
	name := strings.Repeat("😀", 128)
	if len(name) != maxNameBytes || len([]rune(name)) != maxNameRunes {
		t.Fatalf("name bytes %d runes %d", len(name), len([]rune(name)))
	}
	from, err := ParsePeer(name)
	if err != nil {
		t.Fatal(err)
	}
	alice, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	line, err := ParseLine(strings.Repeat("x", MaxPlain))
	if err != nil {
		t.Fatal(err)
	}
	ct, err := seal(alice, from, Held{name: mustPeer(t, "bob"), key: bob.Public()}, mustID(t), line)
	if err != nil {
		t.Fatal(err)
	}
	if len(ct.raw) != MaxBytes {
		t.Fatalf("sealed %d MaxBytes %d", len(ct.raw), MaxBytes)
	}
	if _, err := ParseLine(strings.Repeat("x", MaxPlain+1)); !errors.Is(err, ErrTooBig) {
		t.Fatalf("extra byte: %v", err)
	}
	proof := "cHJvb2YtcHJvb2YtcHJvb2YtcHJvb2YtcHJvb2YtcHJvZg=="
	if _, err := ParseRecipientKey(proof); !errors.Is(err, ErrInvalid) {
		t.Fatalf("proof parsed: %v", err)
	}
}

func TestOpenHoldLeaveLocal(t *testing.T) {
	root := t.TempDir()
	off := filepath.Join(root, "off")
	if _, err := Open(Config{Dir: off, Me: "alice", TTL: 0, Busy: func(string) bool { return false }}); !errors.Is(err, ErrOff) {
		t.Fatalf("off: %v", err)
	}
	if _, err := os.Stat(off); !os.IsNotExist(err) {
		t.Fatal("ttl zero created a directory")
	}
	none := filepath.Join(root, "none")
	if _, err := Open(Config{Dir: none, Me: "alice", TTL: time.Hour}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil busy: %v", err)
	}
	if _, err := os.Stat(none); !os.IsNotExist(err) {
		t.Fatal("nil busy created a directory")
	}

	var puts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		puts++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	dir := filepath.Join(root, "alice")
	box, err := Open(Config{
		Dir: dir, Me: "alice", TTL: time.Hour, Endpoint: srv.URL, Bearer: "tok",
		Busy: func(string) bool { return false },
		HTTP: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, identityFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("identity mode %o", fi.Mode().Perm())
	}
	again, err := Open(Config{
		Dir: dir, Me: "alice", TTL: time.Hour, Endpoint: srv.URL, Bearer: "tok",
		Busy: func(string) bool { return false },
		HTTP: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if again.Public().String() != box.Public().String() {
		t.Fatal("identity was replaced")
	}
	bob, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := box.Hold("bob", bob.Public().String()); err != nil {
		t.Fatal(err)
	}
	bookPath := filepath.Join(dir, bookFile)
	before, err := os.ReadFile(bookPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := box.Hold("bob", bob.Public().String()); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(bookPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("same hold rewrote the book")
	}
	carol, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := box.Hold("bob", carol.Public().String()); !errors.Is(err, ErrHeld) {
		t.Fatalf("different key: %v", err)
	}
	if err := box.Hold("carol", bob.Public().String()); !errors.Is(err, ErrHeld) {
		t.Fatalf("same key: %v", err)
	}
	mid, err := os.ReadFile(bookPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, mid) {
		t.Fatal("refused hold wrote the book")
	}
	if puts != 0 {
		t.Fatalf("hold used the network %d", puts)
	}

	_, err = box.Leave(context.Background(), "carol", "hi")
	if !errors.Is(err, ErrNoKey) {
		t.Fatalf("no key: %v", err)
	}
	if n := outboxCount(t, dir); n != 0 || puts != 0 {
		t.Fatalf("no key outbox %d puts %d", n, puts)
	}

	busy, err := Open(Config{
		Dir: filepath.Join(root, "busy"), Me: "alice", TTL: time.Hour, Endpoint: srv.URL, Bearer: "tok",
		Busy: func(string) bool { return true },
		HTTP: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := busy.Hold("bob", bob.Public().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := busy.Leave(context.Background(), "bob", "hi"); !errors.Is(err, ErrBusy) {
		t.Fatalf("busy: %v", err)
	}
	if n := outboxCount(t, filepath.Join(root, "busy")); n != 0 || puts != 0 {
		t.Fatalf("busy outbox %d puts %d", n, puts)
	}

	longBox, err := Open(Config{
		Dir: filepath.Join(root, "long"), Me: "alice", TTL: time.Hour, Endpoint: srv.URL, Bearer: "tok",
		Busy: func(string) bool { return false },
		HTTP: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := longBox.Hold("bob", bob.Public().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := longBox.Leave(context.Background(), "bob", strings.Repeat("x", MaxPlain+1)); !errors.Is(err, ErrTooBig) {
		t.Fatalf("long: %v", err)
	}
	if n := outboxCount(t, filepath.Join(root, "long")); n != 0 || puts != 0 {
		t.Fatalf("long outbox %d puts %d", n, puts)
	}
}

func TestLeaveRetriesSameBytes(t *testing.T) {
	var mu sync.Mutex
	seen := map[string][][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusOK)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen[r.URL.Path] = append(seen[r.URL.Path], append([]byte(nil), body...))
		n := len(seen[r.URL.Path])
		mu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	bob, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	box, err := Open(Config{
		Dir: dir, Me: "alice", TTL: time.Hour, Endpoint: srv.URL, Bearer: "tok",
		Busy: func(string) bool { return false },
		HTTP: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := box.Hold("bob", bob.Public().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := box.Leave(context.Background(), "bob", "one"); err == nil || Class(err) != "unavailable" {
		t.Fatalf("first: %v", err)
	}
	if outboxCount(t, dir) != 1 {
		t.Fatal("failed put removed the outbox")
	}
	if _, err := box.Leave(context.Background(), "bob", "two"); err == nil || Class(err) != "unavailable" {
		t.Fatalf("second: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	var retried bool
	for _, bodies := range seen {
		if len(bodies) >= 2 && bytes.Equal(bodies[0], bodies[1]) {
			retried = true
		}
	}
	if !retried {
		t.Fatal("retry did not send the same bytes")
	}
}

func TestLeaveConflictKeepsFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	bob, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	box, err := Open(Config{
		Dir: dir, Me: "alice", TTL: time.Hour, Endpoint: srv.URL, Bearer: "tok",
		Busy: func(string) bool { return false },
		HTTP: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := box.Hold("bob", bob.Public().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := box.Leave(context.Background(), "bob", "one"); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict: %v", err)
	}
	if outboxCount(t, dir) != 1 {
		t.Fatal("conflict removed the outbox")
	}
}

func TestMapStatusSentinels(t *testing.T) {
	cases := []struct {
		code int
		want error
	}{
		{http.StatusOK, nil},
		{http.StatusBadRequest, ErrInvalid},
		{http.StatusUnauthorized, ErrUnauthorized},
		{http.StatusForbidden, ErrForbidden},
		{http.StatusNotFound, ErrNotFound},
		{http.StatusConflict, ErrConflict},
		{http.StatusTooManyRequests, ErrRateLimited},
		{http.StatusInternalServerError, ErrUnavailable},
	}
	for _, tc := range cases {
		err := mapStatus(tc.code)
		if tc.want == nil {
			if err != nil {
				t.Fatalf("%d: %v", tc.code, err)
			}
			continue
		}
		if !errors.Is(err, tc.want) {
			t.Fatalf("%d: %v want %v", tc.code, err, tc.want)
		}
	}
	if Class(ErrRateLimited) != "too-many" || Class(ErrUnavailable) != "unavailable" {
		t.Fatal("class words")
	}
}

func TestLeaveMapsHTTPStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	bob, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	box, err := Open(Config{
		Dir: t.TempDir(), Me: "alice", TTL: time.Hour, Endpoint: srv.URL,
		Busy: func(string) bool { return false },
		HTTP: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := box.Hold("bob", bob.Public().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := box.Leave(context.Background(), "bob", "one"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rate limit: %v", err)
	}
}

func TestHoldConcurrent(t *testing.T) {
	box, err := Open(Config{
		Dir: t.TempDir(), Me: "alice", TTL: time.Hour,
		Busy: func(string) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := box.Hold("bob", bob.Public().String()); err != nil {
				t.Errorf("hold: %v", err)
			}
			_ = box.Public()
		}()
	}
	wg.Wait()
}

func outboxCount(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, outboxDir))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			n++
		}
	}
	return n
}

type memDrop struct {
	slot Slot
	body Ciphertext
}

type memRemote struct {
	mu   sync.Mutex
	rows map[string]memDrop
}

func newMemRemote() *memRemote {
	return &memRemote{rows: map[string]memDrop{}}
}

func (m *memRemote) Put(_ context.Context, id DropID, payload []byte) error {
	slot, body, err := DecodeStage(payload)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows[id.String()] = memDrop{slot: slot, body: body}
	return nil
}

func (m *memRemote) Pull(_ context.Context, slot Slot) ([]Stored, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Stored
	for idText, row := range m.rows {
		if row.slot != slot {
			continue
		}
		id, err := ParseDropID(idText)
		if err != nil {
			return nil, err
		}
		out = append(out, Stored{ID: id, Body: row.body})
	}
	return out, nil
}

func (m *memRemote) Delete(_ context.Context, id DropID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rows, id.String())
	return nil
}

func (m *memRemote) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.rows)
}

func (m *memRemote) tamper(id DropID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row := m.rows[id.String()]
	raw := row.body.Bytes()
	raw[len(raw)-1] ^= 0xff
	row.body = RawCiphertext(raw)
	m.rows[id.String()] = row
}

func openCollectBox(t *testing.T, me string, remote Remote) *Box {
	t.Helper()
	box, err := Open(Config{
		Dir: t.TempDir(), Me: me, TTL: time.Hour,
		Busy:   func(string) bool { return false },
		Remote: remote,
	})
	if err != nil {
		t.Fatal(err)
	}
	return box
}

func TestUnsealHoldNameNeedNotMatchSenderName(t *testing.T) {
	alice, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	from := mustPeer(t, "alice")
	id := mustID(t)
	ct, err := seal(alice, from, Held{name: mustPeer(t, "bob"), key: bob.Public()}, id, mustLine(t, "meet at the dock"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := unseal(bob, Held{name: mustPeer(t, "peer-identity-key"), key: alice.Public()}, id, ct)
	if err != nil {
		t.Fatal(err)
	}
	if opened.From.String() != "peer-identity-key" || opened.Text != "meet at the dock" {
		t.Fatalf("%+v", opened)
	}
}

func TestCollectHoldByIdentityNameDelivers(t *testing.T) {
	remote := newMemRemote()
	alice := openCollectBox(t, "alice", remote)
	bob := openCollectBox(t, "bob", remote)
	aliceHold := "alice-identity-pubkey"
	bobHold := "bob-identity-pubkey"
	if err := alice.Hold(bobHold, bob.Public().String()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Hold(aliceHold, alice.Public().String()); err != nil {
		t.Fatal(err)
	}
	id, err := alice.Leave(context.Background(), bobHold, "meet at the dock")
	if err != nil {
		t.Fatal(err)
	}
	var got []Delivered
	if err := bob.Collect(context.Background(), func(d Delivered) error {
		got = append(got, d)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].From.String() != aliceHold || got[0].Text != "meet at the dock" || got[0].ID != id {
		t.Fatalf("collect %+v", got)
	}
	if remote.count() != 0 {
		t.Fatalf("opened drop still on shelf %d", remote.count())
	}
}

func TestCollectLocalNameStillWorks(t *testing.T) {
	remote := newMemRemote()
	alice := openCollectBox(t, "alice", remote)
	bob := openCollectBox(t, "bob", remote)
	if err := alice.Hold("bob", bob.Public().String()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Hold("alice", alice.Public().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Leave(context.Background(), "bob", "meet at the dock"); err != nil {
		t.Fatal(err)
	}
	var got []Delivered
	if err := bob.Collect(context.Background(), func(d Delivered) error {
		got = append(got, d)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].From.String() != "alice" || got[0].Text != "meet at the dock" {
		t.Fatalf("collect %+v", got)
	}
}

func TestCollectUnopenableDropStays(t *testing.T) {
	remote := newMemRemote()
	alice := openCollectBox(t, "alice", remote)
	bob := openCollectBox(t, "bob", remote)
	if err := alice.Hold("bob", bob.Public().String()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Hold("alice", alice.Public().String()); err != nil {
		t.Fatal(err)
	}
	id, err := alice.Leave(context.Background(), "bob", "meet at the dock")
	if err != nil {
		t.Fatal(err)
	}
	remote.tamper(id)
	var shown int
	err = bob.Collect(context.Background(), func(Delivered) error {
		shown++
		return nil
	})
	if !errors.Is(err, ErrUnauth) {
		t.Fatalf("unopenable collect: %v", err)
	}
	if shown != 0 {
		t.Fatalf("unopenable shown %d", shown)
	}
	if remote.count() != 1 {
		t.Fatalf("unopenable drop deleted, shelf %d", remote.count())
	}
}
