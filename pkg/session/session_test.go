package session

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"runtime"
	"testing"
	"time"
)

func pair(t *testing.T) (dialer, listener *Session, key HandshakeKey) {
	t.Helper()
	key, err := NewHandshakeKey()
	if err != nil {
		t.Fatal(err)
	}
	offer, st, err := Offer("req-1", "caller", "target", "caller-id", "target-id", key)
	if err != nil {
		t.Fatal(err)
	}
	reply, listener, err := AcceptOffer(offer, "req-1", "caller", "target", "caller-id", "target-id", key, false)
	if err != nil {
		t.Fatal(err)
	}
	dialer, err = FinishOffer(reply, st)
	if err != nil {
		t.Fatal(err)
	}
	return dialer, listener, key
}

func TestExportedSentinelErrors(t *testing.T) {
	if !errors.Is(ErrRefused, ErrRefused) || ErrRefused.Error() != "refused" {
		t.Fatal("ErrRefused")
	}
	if !errors.Is(ErrFinished, ErrFinished) || ErrFinished.Error() != "finished" {
		t.Fatal("ErrFinished")
	}
	dialer, _, _ := pair(t)
	if _, err := End(dialer); err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(dialer, "after-end", 0); !errors.Is(err, ErrFinished) {
		t.Fatalf("seal after end: %v", err)
	}
	if _, _, err := Open(dialer, []byte{0x03, WireVersion}); !errors.Is(err, ErrFinished) {
		t.Fatalf("open after end: %v", err)
	}
	if _, err := ParsePublic("not-a-key"); !errors.Is(err, ErrRefused) {
		t.Fatalf("parse: %v", err)
	}
}

func TestHandshakeRejectsBadProof(t *testing.T) {
	raw, err := NewHandshakeKey()
	if err != nil {
		t.Fatal(err)
	}
	text := base64.StdEncoding.EncodeToString(raw[:])
	offer, st, err := Offer("req-1", "caller", "target", "caller-id", "target-id", raw)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(offer, raw[:]) || bytes.Contains(offer, []byte(text)) {
		t.Fatal("offer carries the key")
	}
	reply, sess, err := AcceptOffer(offer, "req-1", "caller", "target", "caller-id", "target-id", raw, false)
	if err != nil || sess == nil {
		t.Fatal(err)
	}
	if _, err = FinishOffer(reply, st); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		proof HandshakeKey
		id    string
		key   string
		spent bool
	}{
		{name: "first", proof: flipKey(raw, 0), id: "req-1", key: "caller"},
		{name: "last", proof: flipKey(raw, len(raw)-1), id: "req-1", key: "caller"},
		{name: "missing", id: "req-1", key: "caller"},
		{name: "id", proof: raw, id: "other", key: "caller"},
		{name: "caller", proof: raw, id: "req-1", key: "other"},
		{name: "spent", proof: raw, id: "req-1", key: "caller", spent: true},
	}
	for _, tc := range cases {
		eph, kemEK := offerV3Parts(t, offer)
		input := transcriptV3(typeOffer, tc.id, tc.key, "target", "caller-id", "target-id", eph, nil, kemEK, nil)
		sum := proofMAC(tc.proof[:], input)
		if len(sum) != sha256.Size {
			t.Fatalf("%s mac %d", tc.name, len(sum))
		}
		manual := hmac.New(sha256.New, tc.proof[:])
		_, _ = manual.Write(input)
		if !hmac.Equal(sum, manual.Sum(nil)) {
			t.Fatalf("%s mac ignored part of the proof", tc.name)
		}
		gotReply, gotSess, err := AcceptOffer(offer, tc.id, tc.key, "target", "caller-id", "target-id", tc.proof, tc.spent)
		if err == nil || gotSess != nil || gotReply != nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}
}

func TestRawFrameDoesNotContainPlaintext(t *testing.T) {
	alice, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const id = "req-role"
	ab, err := DeriveHandshakeKey(alice, bob.PublicKey(), id)
	if err != nil {
		t.Fatal(err)
	}
	ba, err := DeriveHandshakeKey(bob, alice.PublicKey(), id)
	if err != nil {
		t.Fatal(err)
	}
	if ab != ba {
		t.Fatal("role order changed the handshake key")
	}
	offer, st, err := Offer(id, "alice", "bob", PublicText(alice.PublicKey()), PublicText(bob.PublicKey()), ab)
	if err != nil {
		t.Fatal(err)
	}
	reply, listener, err := AcceptOffer(offer, id, "alice", "bob", PublicText(alice.PublicKey()), PublicText(bob.PublicKey()), ba, false)
	if err != nil {
		t.Fatal(err)
	}
	dialer, err := FinishOffer(reply, st)
	if err != nil {
		t.Fatal(err)
	}
	const line = "surface-plain-line"
	frame, err := Seal(dialer, line, 0)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(frame, []byte(line)) {
		t.Fatal("frame contains the line")
	}
	got, display, err := Open(listener, frame)
	if err != nil || !display || got != line {
		t.Fatalf("open %q %v %v", got, display, err)
	}
}

func TestSealHidesKnownMessage(t *testing.T) {
	dialer, listener, _ := pair(t)
	const line = "surface-round-trip"
	frame, err := Seal(dialer, line, 0)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(frame, []byte(line)) {
		t.Fatal("ciphertext contains the line")
	}
	got, display, err := Open(listener, frame)
	if err != nil || !display || got != line {
		t.Fatalf("open %q %v %v", got, display, err)
	}
	got, display, err = Open(listener, frame)
	if err != nil || display {
		t.Fatalf("replay %q %v %v", got, display, err)
	}
	if Finished(listener) {
		t.Fatal("replay finished the session")
	}

	otherD, _, _ := pair(t)
	foreign, err := Seal(otherD, line, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = Open(listener, foreign); err == nil {
		t.Fatal("other session opened")
	}
	if Finished(listener) {
		t.Fatal("foreign frame finished the session")
	}

	gapD, gapL, _ := pair(t)
	first, err := Seal(gapD, "one", 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Seal(gapD, "two", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = Open(gapL, second); err == nil {
		t.Fatal("sequence ahead of next opened")
	}
	if Finished(gapL) {
		t.Fatal("gap finished the session")
	}
	got, display, err = Open(gapL, first)
	if err != nil || !display || got != "one" {
		t.Fatalf("in-order after gap %q %v %v", got, display, err)
	}
	got, display, err = Open(gapL, second)
	if err != nil || !display || got != "two" {
		t.Fatalf("second after gap %q %v %v", got, display, err)
	}
}

func TestResumeAndQuit(t *testing.T) {
	dialer, listener, _ := pair(t)
	first, err := Seal(dialer, "one", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, display, err := Open(listener, first); err != nil || !display {
		t.Fatal(err)
	}
	held, err := Seal(dialer, "two", Highest(listener))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(held, []byte("two")) {
		t.Fatal("held line is visible")
	}

	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	deadline := now.Add(time.Second)
	offer, err := ResumeOffer(dialer)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := AcceptResume(listener, offer, now, deadline)
	if err != nil || len(reply) == 0 {
		t.Fatal(err)
	}
	if back, err := AcceptResume(dialer, reply, now, deadline); err != nil || back != nil {
		t.Fatalf("dialer resume %v %v", back, err)
	}
	again, display, err := Open(listener, first)
	if err != nil || display {
		t.Fatalf("replay after resume %q %v %v", again, display, err)
	}
	var sawHeld bool
	for _, frame := range Pending(dialer) {
		plain, display, err := Open(listener, frame)
		if err != nil {
			t.Fatal(err)
		}
		if plain == "one" && display {
			t.Fatal("displayed line returned again")
		}
		if plain == "two" {
			if !display || sawHeld {
				t.Fatalf("held display %v twice %v", display, sawHeld)
			}
			sawHeld = true
		}
	}
	if !sawHeld {
		t.Fatal("held line was not displayed after resume")
	}
	next, err := Seal(dialer, "three", Highest(listener))
	if err != nil {
		t.Fatal(err)
	}
	plain, display, err := Open(listener, next)
	if err != nil || !display || plain != "three" {
		t.Fatalf("next %q %v %v", plain, display, err)
	}

	late := deadline
	before := NextSend(dialer)
	if _, err := AcceptResume(listener, offer, late, deadline); err == nil {
		t.Fatal("deadline equal to now continued")
	}
	if NextSend(dialer) != before || Finished(dialer) {
		t.Fatal("deadline failure changed the dialer")
	}

	end, err := End(dialer)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(end, []byte("/quit")) {
		t.Fatal("end frame contains /quit")
	}
	plain, display, err = Open(listener, end)
	if err != nil || display || plain != "" {
		t.Fatalf("end %q %v %v", plain, display, err)
	}
	if _, err = ResumeOffer(dialer); err == nil {
		t.Fatal("resume after end")
	}
	if _, err = ResumeOffer(listener); err == nil {
		t.Fatal("listener resume after end")
	}

	badD, _, _ := pair(t)
	if _, _, err = Open(badD, []byte("not-a-frame")); err == nil {
		t.Fatal("bad frame opened")
	}
	if Finished(badD) {
		t.Fatal("bad frame finished the session")
	}
	if _, err = ResumeOffer(badD); err != nil {
		t.Fatal("resume after dropped frame")
	}
	if notice := FailureNotice(badD); len(notice) != 0 {
		t.Fatal("dropped frame produced a failure notice")
	}
}

func TestFailureNoticeEndsPeer(t *testing.T) {
	dialer, listener, _ := pair(t)
	first, err := Seal(dialer, "one", 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Seal(dialer, "two", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, display, err := Open(listener, second); err == nil || display {
		t.Fatal("sequence gap opened")
	}
	if Finished(listener) {
		t.Fatal("sequence gap finished the session")
	}
	if notice := FailureNotice(listener); len(notice) != 0 {
		t.Fatal("dropped gap produced a failure notice")
	}
	plain, display, err := Open(listener, first)
	if err != nil || !display || plain != "one" {
		t.Fatalf("first after gap %q %v %v", plain, display, err)
	}
	plain, display, err = Open(listener, second)
	if err != nil || !display || plain != "two" {
		t.Fatalf("second after gap %q %v %v", plain, display, err)
	}

	listener.mu.Lock()
	_ = listener.failLocked()
	listener.mu.Unlock()
	notice := FailureNotice(listener)
	if bytes.Contains(notice, []byte("one")) || bytes.Contains(notice, []byte("/quit")) {
		t.Fatal("notice contains the line")
	}
	plain, display, err = Open(dialer, notice)
	if err != nil || display || plain != "" {
		t.Fatalf("peer end %q %v %v", plain, display, err)
	}
	if !Finished(dialer) || !Finished(listener) {
		t.Fatal("key loss left a side resumable")
	}
	if _, err := ResumeOffer(dialer); err == nil {
		t.Fatal("resume after failure notice")
	}
}

func TestDeletingCurrentKeyHidesPriorMessages(t *testing.T) {
	dialer, listener, _ := pair(t)
	lines := []string{"one", "two", "three"}
	dialerFrames := make([][]byte, 0, len(lines))
	listenerFrames := make([][]byte, 0, len(lines))
	for _, line := range lines {
		frame, err := Seal(dialer, "d-"+line, 0)
		if err != nil {
			t.Fatal(err)
		}
		dialerFrames = append(dialerFrames, frame)
		got, display, err := Open(listener, frame)
		if err != nil || !display || got != "d-"+line {
			t.Fatalf("dialer line %q %v %v", got, display, err)
		}
	}
	for _, line := range lines {
		frame, err := Seal(listener, "l-"+line, Highest(dialer))
		if err != nil {
			t.Fatal(err)
		}
		listenerFrames = append(listenerFrames, frame)
		got, display, err := Open(dialer, frame)
		if err != nil || !display || got != "l-"+line {
			t.Fatalf("listener line %q %v %v", got, display, err)
		}
	}
	again, display, err := Open(listener, dialerFrames[0])
	if err != nil || display {
		t.Fatalf("replay %q %v %v", again, display, err)
	}

	tail, err := Seal(dialer, "tail", Highest(listener))
	if err != nil {
		t.Fatal(err)
	}
	got, display, err := Open(listener, tail)
	if err != nil || !display || got != "tail" {
		t.Fatalf("tail %q %v %v", got, display, err)
	}

	prior := append(append([][]byte{}, dialerFrames...), listenerFrames...)
	prior = append(prior, tail)
	if keyOpens(t, dialer.send, dirDialer, dialerFrames) || keyOpens(t, dialer.send, dirDialer, [][]byte{tail}) {
		t.Fatal("dialer send key opened an earlier dialer frame")
	}
	if keyOpens(t, listener.recv, dirDialer, dialerFrames) || keyOpens(t, listener.recv, dirDialer, [][]byte{tail}) {
		t.Fatal("listener recv key opened an earlier dialer frame")
	}
	if keyOpens(t, listener.send, dirListener, listenerFrames) {
		t.Fatal("listener send key opened an earlier listener frame")
	}
	if keyOpens(t, dialer.recv, dirListener, listenerFrames) {
		t.Fatal("dialer recv key opened an earlier listener frame")
	}
	if keyOpens(t, dialer.resume, dirDialer, prior) || keyOpens(t, listener.resume, dirListener, prior) {
		t.Fatal("resume key opened a chat frame")
	}

	dropKey(dialer)
	dropKey(listener)
	for _, frame := range prior {
		if _, _, err := Open(listener, frame); err == nil {
			t.Fatal("listener opened prior ciphertext after the key was deleted")
		}
		if _, _, err := Open(dialer, frame); err == nil {
			t.Fatal("dialer opened prior ciphertext after the key was deleted")
		}
	}
}

func keyOpens(t *testing.T, key []byte, dir byte, frames [][]byte) bool {
	t.Helper()
	stolen := append([]byte(nil), key...)
	for _, frame := range frames {
		_, seq, _, ct, err := parseChat(frame)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openGCM(stolen, dir, seq, ct, frame[:chatHeader]); err == nil {
			return true
		}
	}
	return false
}

func dropKey(s *Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.send)
	clear(s.recv)
	s.send = nil
	s.recv = nil
}

func offerV3Parts(t *testing.T, offer []byte) (eph, kemEK []byte) {
	t.Helper()
	eph, kemEK, _, err := splitOfferV3(offer)
	if err != nil {
		t.Fatal(err)
	}
	return eph, kemEK
}

func flipKey(in HandshakeKey, i int) HandshakeKey {
	in[i] ^= 0xff
	return in
}

func TestDropUnauthenticatedFrameKeepsSession(t *testing.T) {
	dialer, listener, _ := pair(t)
	first, err := Seal(dialer, "one", 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Seal(dialer, "two", 0)
	if err != nil {
		t.Fatal(err)
	}

	ahead := append([]byte(nil), second...)
	binary.BigEndian.PutUint64(ahead[2:10], 6)
	if _, _, err = Open(listener, ahead); err == nil {
		t.Fatal("forged future sequence opened")
	}
	if Finished(listener) || Highest(listener) != 0 {
		t.Fatal("forged future sequence changed the live session")
	}

	badMAC := append([]byte(nil), first...)
	badMAC[len(badMAC)-1] ^= 0xff
	if _, _, err = Open(listener, badMAC); err == nil {
		t.Fatal("unauthenticated frame opened")
	}
	if Finished(listener) {
		t.Fatal("unauthenticated frame finished the session")
	}

	got, display, err := Open(listener, first)
	if err != nil || !display || got != "one" {
		t.Fatalf("first after drop %q %v %v", got, display, err)
	}
	got, display, err = Open(listener, second)
	if err != nil || !display || got != "two" {
		t.Fatalf("second after drop %q %v %v", got, display, err)
	}
}

func TestReplayUsesFrameHashOnly(t *testing.T) {
	dialer, listener, _ := pair(t)
	frame, err := Seal(dialer, "surface-hash-only", 0)
	if err != nil {
		t.Fatal(err)
	}
	got, display, err := Open(listener, frame)
	if err != nil || !display || got != "surface-hash-only" {
		t.Fatalf("open %q %v %v", got, display, err)
	}

	listener.mu.Lock()
	held, ok := listener.opened[1]
	listener.mu.Unlock()
	if !ok {
		t.Fatal("opened missing sequence 1")
	}
	want := sha256.Sum256(frame)
	if held != want {
		t.Fatal("opened stored something other than the frame hash")
	}
	if bytes.Contains(held[:], []byte("surface-hash-only")) || bytes.Contains(held[:], frame) {
		t.Fatal("opened retained plaintext or the frame")
	}

	again, display, err := Open(listener, frame)
	if err != nil || display || again != "" {
		t.Fatalf("duplicate %q %v %v", again, display, err)
	}
	if Finished(listener) {
		t.Fatal("duplicate finished the session")
	}

	altered := append([]byte(nil), frame...)
	altered[len(altered)-1] ^= 0x01
	if _, _, err = Open(listener, altered); err == nil {
		t.Fatal("altered duplicate opened")
	}
	if Finished(listener) {
		t.Fatal("altered duplicate finished the session")
	}

	next, err := Seal(dialer, "after-replay", 0)
	if err != nil {
		t.Fatal(err)
	}
	got, display, err = Open(listener, next)
	if err != nil || !display || got != "after-replay" {
		t.Fatalf("next after replay %q %v %v", got, display, err)
	}
}

func TestMismatchedWireVersionRejected(t *testing.T) {
	if WireVersion != 2 || WireVersionV3 != 3 {
		t.Fatalf("wire versions %d %d", WireVersion, WireVersionV3)
	}
	dialer, listener, key := pair(t)
	frame, err := Seal(dialer, "versioned", 0)
	if err != nil {
		t.Fatal(err)
	}
	if frame[1] != WireVersionV3 {
		t.Fatalf("sealed version %d", frame[1])
	}

	old := append([]byte(nil), frame...)
	old[1] = 1
	if _, _, err = Open(listener, old); !errors.Is(err, ErrVersion) {
		t.Fatalf("old frame err %v", err)
	}
	if Finished(listener) {
		t.Fatal("old version frame finished the session")
	}

	got, display, err := Open(listener, frame)
	if err != nil || !display || got != "versioned" {
		t.Fatalf("current version after mismatch %q %v %v", got, display, err)
	}

	offer, st, err := Offer("req-ver", "caller", "target", "caller-id", "target-id", key)
	if err != nil {
		t.Fatal(err)
	}
	if offer[1] != WireVersionV3 {
		t.Fatalf("offer version %d", offer[1])
	}
	stale := append([]byte(nil), offer...)
	stale[1] = 1
	if _, _, err = AcceptOffer(stale, "req-ver", "caller", "target", "caller-id", "target-id", key, false); !errors.Is(err, ErrVersion) {
		t.Fatalf("old offer err %v", err)
	}
	reply, _, err := AcceptOffer(offer, "req-ver", "caller", "target", "caller-id", "target-id", key, false)
	if err != nil {
		t.Fatal(err)
	}
	staleReply := append([]byte(nil), reply...)
	staleReply[1] = 1
	if _, err = FinishOffer(staleReply, st); !errors.Is(err, ErrVersion) {
		t.Fatalf("old reply err %v", err)
	}
}

func TestHeaderFlipLeavesSessionUnchanged(t *testing.T) {
	dialer, listener, _ := pair(t)
	first, err := Seal(dialer, "one", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, display, err := Open(listener, first); err != nil || !display {
		t.Fatal(err)
	}
	hello, err := Seal(listener, "hello", Highest(dialer))
	if err != nil {
		t.Fatal(err)
	}
	if _, display, err := Open(dialer, hello); err != nil || !display {
		t.Fatal(err)
	}
	frame, err := Seal(dialer, "bound-header", Highest(listener))
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint64(frame[10:18]) == 0 {
		t.Fatal("expected a non-zero ack on the sealed frame")
	}

	listener.mu.Lock()
	beforeRecv := listener.nextRecv
	beforeAck := listener.peerAck
	listener.mu.Unlock()

	flips := []struct {
		name string
		at   int
	}{
		{name: "type", at: 0},
		{name: "seq", at: 2},
		{name: "ack", at: 10},
	}
	for _, flip := range flips {
		bad := append([]byte(nil), frame...)
		bad[flip.at] ^= 0x01
		if _, _, err = Open(listener, bad); err == nil {
			t.Fatalf("%s flip opened", flip.name)
		}
		listener.mu.Lock()
		gotRecv, gotAck := listener.nextRecv, listener.peerAck
		listener.mu.Unlock()
		if gotRecv != beforeRecv || gotAck != beforeAck {
			t.Fatalf("%s flip changed nextRecv %d ack %d", flip.name, gotRecv, gotAck)
		}
		if Finished(listener) {
			t.Fatalf("%s flip finished the session", flip.name)
		}
	}

	got, display, err := Open(listener, frame)
	if err != nil || !display || got != "bound-header" {
		t.Fatalf("valid after header flip %q %v %v", got, display, err)
	}
}

func TestHandshakeRejectsSwappedTargetOrIdentity(t *testing.T) {
	raw, err := NewHandshakeKey()
	if err != nil {
		t.Fatal(err)
	}
	offer, st, err := Offer("req-1", "caller", "target", "caller-id", "target-id", raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = AcceptOffer(offer, "req-1", "caller", "other-target", "caller-id", "target-id", raw, false); err == nil {
		t.Fatal("swapped target name accepted")
	}
	if _, _, err = AcceptOffer(offer, "req-1", "caller", "target", "caller-id", "other-id", raw, false); err == nil {
		t.Fatal("swapped target identity accepted")
	}
	if _, _, err = AcceptOffer(offer, "req-1", "caller", "target", "other-id", "target-id", raw, false); err == nil {
		t.Fatal("swapped caller identity accepted")
	}

	reply, _, err := AcceptOffer(offer, "req-1", "caller", "target", "caller-id", "target-id", raw, false)
	if err != nil {
		t.Fatal(err)
	}
	st.targetKey = "other-target"
	if _, err = FinishOffer(reply, st); err == nil {
		t.Fatal("swapped target name finished")
	}
	st.targetKey = "target"
	st.targetID = "other-id"
	if _, err = FinishOffer(reply, st); err == nil {
		t.Fatal("swapped target identity finished")
	}
}

func TestSessionMapsStayBoundedAfterAckedFrames(t *testing.T) {
	dialer, listener, _ := pair(t)
	const frames = 10000
	for i := 1; i <= frames; i++ {
		out, err := Seal(dialer, "d", Highest(dialer))
		if err != nil {
			t.Fatal(err)
		}
		got, display, err := Open(listener, out)
		if err != nil || !display || got != "d" {
			t.Fatalf("dialer frame %d %q %v %v", i, got, display, err)
		}
		back, err := Seal(listener, "l", Highest(listener))
		if err != nil {
			t.Fatal(err)
		}
		got, display, err = Open(dialer, back)
		if err != nil || !display || got != "l" {
			t.Fatalf("listener frame %d %q %v %v", i, got, display, err)
		}
		dialer.mu.Lock()
		sentD, openedD := len(dialer.sent), len(dialer.opened)
		dialer.mu.Unlock()
		listener.mu.Lock()
		sentL, openedL := len(listener.sent), len(listener.opened)
		listener.mu.Unlock()
		if sentD > 1 || sentL > 1 {
			t.Fatalf("frame %d sent grew dialer %d listener %d", i, sentD, sentL)
		}
		if openedD > ReplayWindow || openedL > ReplayWindow {
			t.Fatalf("frame %d opened grew dialer %d listener %d", i, openedD, openedL)
		}
	}
	if pending := Pending(dialer); len(pending) != 0 {
		t.Fatalf("acked dialer still pending %d", len(pending))
	}
	if pending := Pending(listener); len(pending) != 1 {
		t.Fatalf("last listener frame pending %d", len(pending))
	}
}

func TestSessionHeapAfterAckedFrames(t *testing.T) {
	dialer, listener, _ := pair(t)
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	const frames = 10000
	for i := 1; i <= frames; i++ {
		out, err := Seal(dialer, "d", Highest(dialer))
		if err != nil {
			t.Fatal(err)
		}
		if _, display, err := Open(listener, out); err != nil || !display {
			t.Fatalf("dialer frame %d %v %v", i, display, err)
		}
		back, err := Seal(listener, "l", Highest(listener))
		if err != nil {
			t.Fatal(err)
		}
		if _, display, err := Open(dialer, back); err != nil || !display {
			t.Fatalf("listener frame %d %v %v", i, display, err)
		}
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	dialer.mu.Lock()
	sentD, openedD := len(dialer.sent), len(dialer.opened)
	dialer.mu.Unlock()
	listener.mu.Lock()
	sentL, openedL := len(listener.sent), len(listener.opened)
	listener.mu.Unlock()
	t.Logf("heap before %d after %d delta %d sent %d/%d opened %d/%d",
		before.HeapAlloc, after.HeapAlloc, int64(after.HeapAlloc)-int64(before.HeapAlloc),
		sentD, sentL, openedD, openedL)
	if sentD > 1 || sentL > 1 || openedD > ReplayWindow || openedL > ReplayWindow {
		t.Fatalf("maps sent %d/%d opened %d/%d", sentD, sentL, openedD, openedL)
	}
}

func TestReplayBelowWindowIsRejected(t *testing.T) {
	dialer, listener, _ := pair(t)
	first, err := Seal(dialer, "first", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, display, err := Open(listener, first); err != nil || !display {
		t.Fatal(err)
	}
	var recent []byte
	for i := 2; i <= ReplayWindow+1; i++ {
		frame, err := Seal(dialer, "n", Highest(dialer))
		if err != nil {
			t.Fatal(err)
		}
		if _, display, err := Open(listener, frame); err != nil || !display {
			t.Fatalf("frame %d %v %v", i, display, err)
		}
		recent = frame
	}
	again, display, err := Open(listener, recent)
	if err != nil || display || again != "" {
		t.Fatalf("in-window replay %q %v %v", again, display, err)
	}
	if _, _, err = Open(listener, first); err == nil {
		t.Fatal("replay below the window was accepted")
	}
	if Finished(listener) {
		t.Fatal("old replay finished the session")
	}
	next, err := Seal(dialer, "after-old-replay", Highest(dialer))
	if err != nil {
		t.Fatal(err)
	}
	got, display, err := Open(listener, next)
	if err != nil || !display || got != "after-old-replay" {
		t.Fatalf("live frame after old replay %q %v %v", got, display, err)
	}
}

func TestResumeKeepsUnackedFramesAfterAckTrim(t *testing.T) {
	dialer, listener, _ := pair(t)
	first, err := Seal(dialer, "one", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, display, err := Open(listener, first); err != nil || !display {
		t.Fatal(err)
	}
	if _, err := Seal(dialer, "two", Highest(listener)); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	deadline := now.Add(time.Second)
	offer, err := ResumeOffer(dialer)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := AcceptResume(listener, offer, now, deadline)
	if err != nil || len(reply) == 0 {
		t.Fatal(err)
	}
	if back, err := AcceptResume(dialer, reply, now, deadline); err != nil || back != nil {
		t.Fatalf("dialer resume %v %v", back, err)
	}
	dialer.mu.Lock()
	kept := len(dialer.sent)
	_, hasFirst := dialer.sent[1]
	_, hasHeld := dialer.sent[2]
	dialer.mu.Unlock()
	if kept != 1 || hasFirst || !hasHeld {
		t.Fatalf("acked trim sent %d first %v held %v", kept, hasFirst, hasHeld)
	}
	pending := Pending(dialer)
	if len(pending) != 1 {
		t.Fatalf("pending after resume %d", len(pending))
	}
	plain, display, err := Open(listener, pending[0])
	if err != nil || !display || plain != "two" {
		t.Fatalf("held after resume %q %v %v", plain, display, err)
	}
}

func TestHKDFInfoSeparatesCallerTargetBoundaries(t *testing.T) {
	left := deriveInfo("surface-chain-dialer-v2", "ab", "c")
	right := deriveInfo("surface-chain-dialer-v2", "a", "bc")
	if bytes.Equal(left, right) {
		t.Fatal("HKDF info collided across caller/target boundary")
	}
	shared := bytes.Repeat([]byte{0x11}, 32)
	proof := bytes.Repeat([]byte{0x22}, 32)
	leftKey, err := derive(shared, proof, "ab", "c", "surface-chain-dialer-v2")
	if err != nil {
		t.Fatal(err)
	}
	rightKey, err := derive(shared, proof, "a", "bc", "surface-chain-dialer-v2")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(leftKey, rightKey) {
		t.Fatal("HKDF key collided across caller/target boundary")
	}
}
