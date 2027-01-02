package session

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestWireV3HandshakeRoundTrip(t *testing.T) {
	key, err := NewHandshakeKey()
	if err != nil {
		t.Fatal(err)
	}
	offer, st, err := Offer("req-v3", "caller", "target", "caller-id", "target-id", key)
	if err != nil {
		t.Fatal(err)
	}
	if offer[1] != WireVersionV3 {
		t.Fatalf("offer version %d", offer[1])
	}
	if _, _, _, err := splitOfferV3(offer); err != nil {
		t.Fatal(err)
	}
	reply, listener, err := AcceptOffer(offer, "req-v3", "caller", "target", "caller-id", "target-id", key, false)
	if err != nil {
		t.Fatal(err)
	}
	if reply[1] != WireVersionV3 || !Hybrid(listener) {
		t.Fatalf("reply version %d hybrid %v", reply[1], Hybrid(listener))
	}
	dialer, err := FinishOffer(reply, st)
	if err != nil {
		t.Fatal(err)
	}
	if !Hybrid(dialer) || SessionWire(dialer) != WireVersionV3 {
		t.Fatal("dialer session is not hybrid wire-v3")
	}
	frame, err := Seal(dialer, "hybrid-line", 0)
	if err != nil {
		t.Fatal(err)
	}
	if frame[1] != WireVersionV3 {
		t.Fatalf("chat version %d", frame[1])
	}
	got, display, err := Open(listener, frame)
	if err != nil || !display || got != "hybrid-line" {
		t.Fatalf("open %q %v %v", got, display, err)
	}
}

func TestWireV2StillWorks(t *testing.T) {
	key, err := NewHandshakeKey()
	if err != nil {
		t.Fatal(err)
	}
	offer, st, err := OfferV2("req-v2", "caller", "target", "caller-id", "target-id", key)
	if err != nil {
		t.Fatal(err)
	}
	if offer[1] != WireVersion {
		t.Fatalf("offer version %d", offer[1])
	}
	reply, listener, err := AcceptOffer(offer, "req-v2", "caller", "target", "caller-id", "target-id", key, false)
	if err != nil {
		t.Fatal(err)
	}
	dialer, err := FinishOffer(reply, st)
	if err != nil {
		t.Fatal(err)
	}
	if Hybrid(dialer) || Hybrid(listener) || SessionWire(dialer) != WireVersion {
		t.Fatal("v2 session marked hybrid")
	}
	frame, err := Seal(dialer, "classic", 0)
	if err != nil {
		t.Fatal(err)
	}
	got, display, err := Open(listener, frame)
	if err != nil || !display || got != "classic" {
		t.Fatalf("open %q %v %v", got, display, err)
	}
}

func TestOldListenerRejectsV3Offer(t *testing.T) {
	key, err := NewHandshakeKey()
	if err != nil {
		t.Fatal(err)
	}
	offer, _, err := Offer("req-old", "caller", "target", "caller-id", "target-id", key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := AcceptOfferV2(offer, "req-old", "caller", "target", "caller-id", "target-id", key, false); !errors.Is(err, ErrVersion) {
		t.Fatalf("old listener err %v", err)
	}
}

func TestWireV3KnownAnswer(t *testing.T) {
	callerPriv := mustX25519(t, 0x11)
	targetPriv := mustX25519(t, 0x22)
	callerID := PublicText(callerPriv.PublicKey())
	targetID := PublicText(targetPriv.PublicKey())
	if callerID != "e06Qm75__kTEZaIgA31gjuNYl9Me-XLwf3SJLLD3PxM" || targetID != "D6poTtKIZ7l_Smot7l34zpdOdrcBjj8iocTPJnhXDyA" {
		t.Fatalf("identity text %s %s", callerID, targetID)
	}
	key, err := DeriveHandshakeKey(callerPriv, targetPriv.PublicKey(), "kat-request-id")
	if err != nil {
		t.Fatal(err)
	}
	dialerEph := mustX25519(t, 0x33)
	listenerEph := mustX25519(t, 0x44)
	offer, st, err := offerV3Fixed("kat-request-id", "caller", "target", callerID, targetID, key, dialerEph, bytes.Repeat([]byte{0x55}, 64))
	if err != nil {
		t.Fatal(err)
	}
	reply, listener, th, confirm, root, err := acceptOfferV3KAT(offer, "kat-request-id", "caller", "target", callerID, targetID, key, listenerEph, bytes.Repeat([]byte{0x66}, 32))
	if err != nil {
		t.Fatal(err)
	}
	dialer, err := FinishOffer(reply, st)
	if err != nil {
		t.Fatal(err)
	}
	assertHex(t, "th", th, katTH)
	assertHex(t, "confirm", confirm, katConfirm)
	assertHex(t, "root", root, katRoot)
	assertHex(t, "dialer send", dialer.send, katDialerSend)
	assertHex(t, "dialer recv", dialer.recv, katDialerRecv)
	assertHex(t, "resume", dialer.resume, katResume)
	assertHex(t, "listener send", listener.send, katDialerRecv)

	ssX, err := sharedSecret(dialerEph, listenerEph.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	_, kemCT, _, err := splitReplyV3(reply)
	if err != nil {
		t.Fatal(err)
	}
	ssPQ, err := st.kem.Decapsulate(kemCT)
	if err != nil {
		t.Fatal(err)
	}
	flippedX := append([]byte(nil), ssX...)
	flippedX[0] ^= 0xff
	other, err := newSessionV3(dirDialer, "kat-request-id", "caller", "target", flippedX, ssPQ, key, th)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(other.send, dialer.send) {
		t.Fatal("changing ss_x25519 left the dialer chain key unchanged")
	}
	flippedPQ := append([]byte(nil), ssPQ...)
	flippedPQ[0] ^= 0xff
	other, err = newSessionV3(dirDialer, "kat-request-id", "caller", "target", ssX, flippedPQ, key, th)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(other.send, dialer.send) {
		t.Fatal("changing ss_mlkem left the dialer chain key unchanged")
	}
}

func TestWireV3LabelsDoNotCollide(t *testing.T) {
	labels := []string{
		labelConfirmV3, labelHybridV3, labelDialerV3, labelListenV3, labelResumeV3,
		"surface-admit-v2", "surface-chain-dialer-v2", "surface-chain-listener-v2", "surface-resume-v2",
		"surface-x3dh-v1", "surface-x3dh-v1-pq", "surface-pqxdh-v1",
		"surface-spk-v1", "surface-pqpk-v1", "surface-mailbox-v2", "surface-mailbox-hpke-v1",
		"surface-dr-rk-v1", "surface-dr-msg-v1", "surface-ice-frame-v1",
	}
	seen := map[string]struct{}{}
	for _, label := range labels {
		if _, ok := seen[label]; ok {
			t.Fatalf("duplicate label %s", label)
		}
		seen[label] = struct{}{}
	}
	for _, label := range []string{labelConfirmV3, labelHybridV3, labelDialerV3, labelListenV3, labelResumeV3} {
		if label == "surface-pqxdh-v1" || bytes.HasSuffix([]byte(label), []byte("-v2")) {
			t.Fatalf("v3 label reused an old name: %s", label)
		}
	}
}

func TestWireV3FailureTable(t *testing.T) {
	key, err := NewHandshakeKey()
	if err != nil {
		t.Fatal(err)
	}
	offer, st, err := Offer("req-fail", "caller", "target", "caller-id", "target-id", key)
	if err != nil {
		t.Fatal(err)
	}

	badVer := append([]byte(nil), offer...)
	badVer[1] = 9
	if _, _, err := AcceptOffer(badVer, "req-fail", "caller", "target", "caller-id", "target-id", key, false); !errors.Is(err, ErrVersion) {
		t.Fatalf("version err %v", err)
	}

	short := offer[:len(offer)-1]
	if _, _, err := AcceptOffer(short, "req-fail", "caller", "target", "caller-id", "target-id", key, false); err == nil {
		t.Fatal("truncated offer accepted")
	}

	badEK := append([]byte(nil), offer...)
	badEK[len(badEK)-40] ^= 0xff
	if _, _, err := AcceptOffer(badEK, "req-fail", "caller", "target", "caller-id", "target-id", key, false); err == nil {
		t.Fatal("bad kemEK accepted")
	}

	badMAC := append([]byte(nil), offer...)
	badMAC[len(badMAC)-1] ^= 0xff
	if _, _, err := AcceptOffer(badMAC, "req-fail", "caller", "target", "caller-id", "target-id", key, false); err == nil {
		t.Fatal("offer MAC mismatch accepted")
	}

	reply, _, err := AcceptOffer(offer, "req-fail", "caller", "target", "caller-id", "target-id", key, false)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := FinishOffer(reply[:len(reply)-1], st); !errors.Is(err, ErrV3Handshake) {
		t.Fatalf("truncated reply err %v", err)
	}
	badCT := append([]byte(nil), reply...)
	// keep length, flip a ciphertext byte: confirm MAC must fail
	badCT[40] ^= 0xff
	if _, err := FinishOffer(badCT, st); !errors.Is(err, ErrV3Handshake) {
		t.Fatalf("tampered ciphertext err %v", err)
	}
	badReplyMAC := append([]byte(nil), reply...)
	badReplyMAC[len(badReplyMAC)-1] ^= 0xff
	if _, err := FinishOffer(badReplyMAC, st); !errors.Is(err, ErrV3Handshake) {
		t.Fatalf("reply MAC err %v", err)
	}

	v2offer, v2st, err := OfferV2("req-fail", "caller", "target", "caller-id", "target-id", key)
	if err != nil {
		t.Fatal(err)
	}
	v2reply, _, err := AcceptOffer(v2offer, "req-fail", "caller", "target", "caller-id", "target-id", key, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FinishOffer(v2reply, st); !errors.Is(err, ErrV3Handshake) {
		t.Fatalf("v2 reply to v3 offer err %v", err)
	}
	if _, err := FinishOffer(reply, v2st); err == nil {
		t.Fatal("v3 reply finished a v2 offer")
	}

	rewritten := append([]byte(nil), reply...)
	rewritten[1] = WireVersion
	if _, err := FinishOffer(rewritten, st); !errors.Is(err, ErrV3Handshake) {
		t.Fatalf("rewritten version err %v", err)
	}
}

func TestWireV3ResumeAndVersionMismatch(t *testing.T) {
	dialer, listener, _ := pair(t)
	offer, err := ResumeOffer(dialer)
	if err != nil {
		t.Fatal(err)
	}
	if offer[1] != WireVersionV3 {
		t.Fatalf("resume version %d", offer[1])
	}
	now := time.Now()
	reply, err := AcceptResume(listener, offer, now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if reply[1] != WireVersionV3 {
		t.Fatalf("resume reply version %d", reply[1])
	}
	if _, err := AcceptResume(dialer, reply, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	mismatch := append([]byte(nil), offer...)
	mismatch[1] = WireVersion
	if _, err := AcceptResume(listener, mismatch, now, now.Add(time.Minute)); !errors.Is(err, ErrVersion) {
		t.Fatalf("resume mismatch err %v", err)
	}
}

func TestOfferNamesReadsV3(t *testing.T) {
	key, err := NewHandshakeKey()
	if err != nil {
		t.Fatal(err)
	}
	offer, _, err := Offer("req-names", "caller-key", "target", "caller-id", "target-id", key)
	if err != nil {
		t.Fatal(err)
	}
	id, caller, err := OfferNames(offer)
	if err != nil || id != "req-names" || caller != "caller-key" {
		t.Fatalf("names %q %q %v", id, caller, err)
	}
}

const (
	katTH         = "65ce2f66f0b4006f03e3ff643415ad13c937d2ab0f80656d57e5eb8f487d51a3"
	katConfirm    = "95c68e33cefb42bf7f8c4978aa6e9447bc01d9f33ace21eb6cf55de2f1e44b50"
	katRoot       = "ad3973b7a3ed5920a49616a3d25aea34e9786a6b99381ffbe41bf57fd1437b01"
	katDialerSend = "75168fd90110b623723285f2e5b238533643434913039d51df92246173f41b40"
	katDialerRecv = "8ae10539993641e70809eef9678a4bd50c7d813882bfe5395b37662b81180ea6"
	katResume     = "e15dc0d19c8841a105a6c796cdf5d51a69fd830f6d41a4dccd1afb32829dbd1d"
)

func acceptOfferV3KAT(msg []byte, requestID, callerKey, targetKey, callerID, targetID string, key HandshakeKey, listenerEph *ecdh.PrivateKey, rnd []byte) (reply []byte, sess *Session, th, confirm, root []byte, err error) {
	eph, kemEK, mac, err := splitOfferV3(msg)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	offerTr := transcriptV3(typeOffer, requestID, callerKey, targetKey, callerID, targetID, eph, nil, kemEK, nil)
	if !hmacEqual(proofMAC(key[:], offerTr), mac) {
		return nil, nil, nil, nil, nil, ErrRefused
	}
	ek, err := mlkem.NewEncapsulationKey1024(kemEK)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	ssPQ, kemCT, err := mlkemtest.Encapsulate1024(ek, rnd)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	mine := listenerEph.PublicKey().Bytes()
	ssX, err := sharedSecret(listenerEph, eph)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	replyTr := transcriptV3(typeReply, requestID, callerKey, targetKey, callerID, targetID, eph, mine, kemEK, kemCT)
	th = transcriptHash(offerTr, replyTr)
	confirm, err = confirmKey(ssX, ssPQ, key, th)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	ikm := hybridIKM(ssX, ssPQ)
	info := appendLen(nil, []byte(labelHybridV3))
	info = appendLen(info, th)
	info = appendLen(info, []byte(callerKey))
	info = appendLen(info, []byte(targetKey))
	root, err = hkdf.Key(sha256.New, ikm, key[:], string(info), chainBytes)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	sess, err = newSessionV3(dirListener, requestID, callerKey, targetKey, ssX, ssPQ, key, th)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	return handshakeV3Reply(mine, kemCT, confirm, replyTr), sess, th, confirm, root, nil
}

func hmacEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

func mustX25519(t *testing.T, fill byte) *ecdh.PrivateKey {
	t.Helper()
	priv, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func assertHex(t *testing.T, name string, got []byte, want string) {
	t.Helper()
	if want == "" {
		t.Fatalf("%s KAT is empty; got %s", name, hex.EncodeToString(got))
	}
	if hex.EncodeToString(got) != want {
		t.Fatalf("%s got %s want %s", name, hex.EncodeToString(got), want)
	}
}
