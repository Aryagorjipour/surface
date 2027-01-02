// Package session is the direct-chat codec. The Connector never sees these frames.
//
// Peer identifiers are unpadded base64url X25519 identity public keys
// ([PublicText]). Handshake state is the exported [Handshake] type.
//
// Live chats use [Session]. [Offer] speaks wire-v3 (X25519 + ML-KEM-1024).
// [OfferV2] remains for classical fallback and old-peer interop. Asynchronous
// X3DH initiation, the Double Ratchet, safety numbers, and mailbox envelopes
// live alongside that codec. Those APIs do not change [Session] frames.
//
// This is a pre-release internal API. It is not yet tagged or released as a
// public module.
package session

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	typeOffer   = 0x01
	typeReply   = 0x02
	typeChat    = 0x03
	typeEnd     = 0x04
	typeResume  = 0x05
	typeResume2 = 0x06

	dirDialer   = 0x01
	dirListener = 0x02

	chainBytes   = 32
	chainMessage = 0x01
	chainNext    = 0x02

	chatHeader = 22
)

// ReplayWindow is how many recently opened sequences a live session keeps
// for duplicate detection. A replay of a sequence at or below
// highest-ReplayWindow is refused. Resume applies the peer's highest
// displayed sequence as an ack, so Pending only retransmits frames the
// peer has not displayed; those frames are newer than this window.
const ReplayWindow = 1024

// WireVersion is the classical session codec version carried on wire-v2 frames.
const WireVersion byte = 2

// WireVersionV3 is the hybrid live codec version (X25519 + ML-KEM-1024).
const WireVersionV3 byte = 3

var (
	// ErrRefused is returned when a handshake, proof, or frame is rejected.
	ErrRefused = errors.New("refused")
	// ErrFinished is returned when Seal, Open, or End is called on a finished session.
	ErrFinished = errors.New("finished")
	// ErrVersion is returned when a handshake, resume, or chat frame is not version 2 or 3.
	ErrVersion = errors.New("session wire version")
	// ErrV3Handshake is returned when a received wire-v3 reply fails. Callers must not retry wire-v2.
	ErrV3Handshake = errors.New("wire-v3 handshake failed")
	// ErrClassicalRefused is returned when wire-v2 is refused by strict PQ-only mode or a known-v3 pin.
	ErrClassicalRefused = errors.New("classical wire-v2 refused")
	// ErrNeedV2Fallback is returned when a wire-v3 attempt closed or timed out before any reply.
	ErrNeedV2Fallback = errors.New("wire-v3 reply missing")
)

const (
	// ClassicalFallbackNotice is the one-time visible notice after a wire-v2 fallback.
	ClassicalFallbackNotice = "! Classical fallback — this session did not use ML-KEM-1024"
	// StrictPQOnlyReason is shown when --live-pq-only refuses classical wire-v2.
	StrictPQOnlyReason = "peer did not complete wire-v3; this client refuses classical wire-v2"
	// KnownV3Reason is shown when a peer that already completed wire-v3 is offered or offers wire-v2.
	KnownV3Reason = "peer previously completed wire-v3; classical wire-v2 is refused"
	// V3HandshakeWarning is shown when a received wire-v3 reply fails.
	V3HandshakeWarning = "! wire-v3 reply failed; classical retry refused"
)

// HandshakeKey is the 32-byte admission proof both peers derive for one request.
type HandshakeKey [32]byte

// NewHandshakeKey returns a random HandshakeKey.
func NewHandshakeKey() (HandshakeKey, error) {
	var key HandshakeKey
	if _, err := rand.Read(key[:]); err != nil {
		return HandshakeKey{}, err
	}
	return key, nil
}

// DeriveHandshakeKey derives the admission proof from the two identity keys and the request id.
// The result does not depend on which peer is passed first.
func DeriveHandshakeKey(mine *ecdh.PrivateKey, theirs *ecdh.PublicKey, requestID string) (HandshakeKey, error) {
	if mine == nil || theirs == nil {
		return HandshakeKey{}, ErrRefused
	}
	shared, err := mine.ECDH(theirs)
	if err != nil {
		return HandshakeKey{}, err
	}
	defer clear(shared)
	raw, err := hkdf.Key(sha256.New, shared, []byte(requestID), "surface-admit-v2", len(HandshakeKey{}))
	if err != nil {
		return HandshakeKey{}, err
	}
	var key HandshakeKey
	copy(key[:], raw)
	clear(raw)
	return key, nil
}

// PublicText is the unpadded base64url form of a 32-byte X25519 public key.
// The result is 43 URL-safe characters and can be used as a peer key.
func PublicText(pub *ecdh.PublicKey) string {
	if pub == nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(pub.Bytes())
}

// ParsePublic decodes a canonical unpadded base64url X25519 public key.
func ParsePublic(text string) (*ecdh.PublicKey, error) {
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(raw) != 32 {
		return nil, ErrRefused
	}
	if base64.RawURLEncoding.EncodeToString(raw) != text {
		return nil, ErrRefused
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, ErrRefused
	}
	return pub, nil
}

// ValidPublic reports whether text is a canonical unpadded base64url X25519 public key.
func ValidPublic(text string) bool {
	_, err := ParsePublic(text)
	return err == nil
}

// Handshake is the dialer's in-progress offer. Pass it to [FinishOffer] with the listener reply.
// Callers must treat the value as opaque.
type Handshake struct {
	requestID string
	callerKey string
	targetKey string
	callerID  string
	targetID  string
	key       HandshakeKey
	priv      *ecdh.PrivateKey
	eph       []byte
	wire      byte
	kem       *mlkem.DecapsulationKey1024
	kemEK     []byte
}

func frameHash(frame []byte) [sha256.Size]byte {
	return sha256.Sum256(frame)
}

// Session is one admitted direct chat. Its chain keys stay in this process.
type Session struct {
	mu       sync.Mutex
	request  string
	caller   string
	target   string
	sendDir  byte
	send     []byte
	recv     []byte
	resume   []byte
	nextSend uint64
	nextRecv uint64
	highest  uint64
	peerAck  uint64
	sent     map[uint64][]byte
	opened   map[uint64][sha256.Size]byte
	finished bool
	notice   []byte
	wire     byte
	hybrid   bool
}

// Hybrid reports whether sess completed a wire-v3 hybrid handshake.
func Hybrid(sess *Session) bool {
	if sess == nil {
		return false
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.hybrid
}

// SessionWire returns the live codec version of sess, or 0 when sess is nil.
func SessionWire(sess *Session) byte {
	if sess == nil {
		return 0
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.wire == 0 {
		return WireVersion
	}
	return sess.wire
}

func liveWire(v byte) bool {
	return v == WireVersion || v == WireVersionV3
}

func sessionWire(sess *Session) byte {
	if sess == nil || sess.wire == 0 {
		return WireVersion
	}
	return sess.wire
}

// Offer builds a wire-v3 type 0x01 handshake message and the dialer [Handshake].
// callerID and targetID are the peers' identity public keys in [PublicText] form.
func Offer(requestID, callerKey, targetKey, callerID, targetID string, key HandshakeKey) ([]byte, *Handshake, error) {
	return offerV3(requestID, callerKey, targetKey, callerID, targetID, key)
}

// OfferV2 builds a classical wire-v2 type 0x01 handshake message.
func OfferV2(requestID, callerKey, targetKey, callerID, targetID string, key HandshakeKey) ([]byte, *Handshake, error) {
	priv, eph, err := newEph()
	if err != nil {
		return nil, nil, err
	}
	msg := handshake(typeOffer, requestID, callerKey, targetKey, callerID, targetID, eph, nil, key)
	st := &Handshake{
		requestID: requestID,
		callerKey: callerKey,
		targetKey: targetKey,
		callerID:  callerID,
		targetID:  targetID,
		key:       key,
		priv:      priv,
		eph:       eph,
		wire:      WireVersion,
	}
	return msg, st, nil
}

// AcceptOffer checks a type 0x01 message and returns the type 0x02 reply and the listener session.
// Version 3 completes wire-v3. Version 2 completes classical wire-v2.
// alreadyAdmitted refuses a second accept for the same request.
func AcceptOffer(msg []byte, requestID, callerKey, targetKey, callerID, targetID string, key HandshakeKey, alreadyAdmitted bool) ([]byte, *Session, error) {
	if err := checkWire(msg); err != nil {
		return nil, nil, err
	}
	if msg[1] == WireVersionV3 {
		return acceptOfferV3(msg, requestID, callerKey, targetKey, callerID, targetID, key, alreadyAdmitted)
	}
	return acceptOfferV2(msg, requestID, callerKey, targetKey, callerID, targetID, key, alreadyAdmitted)
}

// AcceptOfferV2 is the classical-only listener. A wire-v3 offer returns [ErrVersion].
func AcceptOfferV2(msg []byte, requestID, callerKey, targetKey, callerID, targetID string, key HandshakeKey, alreadyAdmitted bool) ([]byte, *Session, error) {
	if len(msg) < 2 {
		return nil, nil, ErrRefused
	}
	if msg[1] != WireVersion {
		return nil, nil, ErrVersion
	}
	return acceptOfferV2(msg, requestID, callerKey, targetKey, callerID, targetID, key, alreadyAdmitted)
}

func acceptOfferV2(msg []byte, requestID, callerKey, targetKey, callerID, targetID string, key HandshakeKey, alreadyAdmitted bool) ([]byte, *Session, error) {
	eph, mac, err := splitOffer(msg)
	if err != nil {
		return nil, nil, err
	}
	input := macInput(typeOffer, requestID, callerKey, targetKey, callerID, targetID, eph, nil)
	sum := proofMAC(key[:], input)
	if !hmac.Equal(sum, mac) {
		return nil, nil, ErrRefused
	}
	if alreadyAdmitted {
		return nil, nil, ErrRefused
	}
	priv, mine, err := newEph()
	if err != nil {
		return nil, nil, err
	}
	shared, err := sharedSecret(priv, eph)
	if err != nil {
		return nil, nil, ErrRefused
	}
	sess, err := newSession(dirListener, requestID, callerKey, targetKey, shared, key)
	if err != nil {
		return nil, nil, err
	}
	reply := handshake(typeReply, requestID, callerKey, targetKey, callerID, targetID, eph, mine, key)
	return reply, sess, nil
}

// FinishOffer checks a type 0x02 reply and returns the dialer session.
// A wire-v3 offer accepts only a wire-v3 reply. A failed v3 reply is [ErrV3Handshake].
func FinishOffer(reply []byte, state *Handshake) (*Session, error) {
	if state == nil {
		return nil, ErrRefused
	}
	offered := state.wire
	if offered == 0 {
		offered = WireVersion
	}
	if offered == WireVersionV3 {
		if len(reply) < 2 {
			return nil, fmt.Errorf("%w: truncated reply", ErrV3Handshake)
		}
		if !liveWire(reply[1]) {
			return nil, ErrVersion
		}
		if reply[1] != WireVersionV3 {
			return nil, fmt.Errorf("%w: dialer offered wire-v3 and received a version %d reply", ErrV3Handshake, reply[1])
		}
		sess, err := finishOfferV3(reply, state)
		if err != nil {
			if errors.Is(err, ErrVersion) || errors.Is(err, ErrV3Handshake) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %v", ErrV3Handshake, err)
		}
		return sess, nil
	}
	return finishOfferV2(reply, state)
}

func finishOfferV2(reply []byte, state *Handshake) (*Session, error) {
	mine, mac, err := splitReply(reply)
	if err != nil {
		return nil, err
	}
	input := macInput(typeReply, state.requestID, state.callerKey, state.targetKey, state.callerID, state.targetID, state.eph, mine)
	sum := proofMAC(state.key[:], input)
	if !hmac.Equal(sum, mac) {
		return nil, ErrRefused
	}
	shared, err := sharedSecret(state.priv, mine)
	if err != nil {
		return nil, ErrRefused
	}
	return newSession(dirDialer, state.requestID, state.callerKey, state.targetKey, shared, state.key)
}

// Seal encrypts plaintext as a type 0x03 chat frame.
// ack is the highest sequence this side has displayed. Zero means none.
func Seal(sess *Session, plaintext string, ack uint64) ([]byte, error) {
	if sess == nil {
		return nil, ErrRefused
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.sealLocked(typeChat, plaintext, ack)
}

// End seals an empty type 0x04 frame and finishes this side.
func End(sess *Session) ([]byte, error) {
	if sess == nil {
		return nil, ErrRefused
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	frame, err := sess.sealLocked(typeEnd, "", 0)
	if err != nil {
		return nil, err
	}
	sess.finished = true
	return frame, nil
}

// Open decrypts a chat or end frame.
// An already displayed sequence inside [ReplayWindow] returns display false
// and a nil error. A replay at or below highest-[ReplayWindow] is refused.
// Delivery stays strict in-order. A frame that fails to parse, carries the
// wrong wire version, fails authentication, or is outside the next sequence
// is dropped: Open returns an error and the session stays live.
func Open(sess *Session, frame []byte) (plaintext string, display bool, err error) {
	if sess == nil {
		return "", false, ErrRefused
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.finished {
		return "", false, ErrFinished
	}
	if len(sess.send) != chainBytes || len(sess.recv) != chainBytes {
		return "", false, sess.failLocked()
	}
	typ, seq, ack, ct, perr := parseChat(frame)
	if perr != nil {
		return "", false, perr
	}
	if len(frame) < 2 || frame[1] != sessionWire(sess) {
		return "", false, ErrVersion
	}
	if typ != typeChat && typ != typeEnd {
		return "", false, ErrRefused
	}
	if seq == 0 || seq > sess.nextRecv {
		return "", false, ErrRefused
	}
	if seq < sess.nextRecv {
		if sess.belowReplayWindow(seq) {
			return "", false, ErrRefused
		}
		return sess.replayLocked(seq, frame)
	}
	mk, next := chainStep(sess.recv)
	defer clear(mk)
	plain, oerr := openGCM(mk, otherDir(sess.sendDir), seq, ct, frame[:chatHeader])
	if oerr != nil {
		clear(next)
		return "", false, ErrRefused
	}
	sess.applyAck(ack)
	if typ == typeEnd {
		if plain != "" {
			clear(next)
			return "", false, ErrRefused
		}
		clear(sess.recv)
		sess.recv = next
		sess.finished = true
		return "", false, nil
	}
	sess.opened[seq] = frameHash(frame)
	clear(sess.recv)
	sess.recv = next
	sess.nextRecv = seq + 1
	if seq > sess.highest {
		sess.highest = seq
	}
	sess.trimOpenedLocked()
	return plain, true, nil
}

func (s *Session) belowReplayWindow(seq uint64) bool {
	return s.highest >= ReplayWindow && seq <= s.highest-ReplayWindow
}

func (s *Session) trimOpenedLocked() {
	if s.highest <= ReplayWindow {
		return
	}
	delete(s.opened, s.highest-ReplayWindow)
}

func (s *Session) replayLocked(seq uint64, frame []byte) (string, bool, error) {
	held, ok := s.opened[seq]
	if !ok {
		return "", false, ErrRefused
	}
	sum := frameHash(frame)
	if !hmac.Equal(held[:], sum[:]) {
		return "", false, ErrRefused
	}
	return "", false, nil
}

// failLocked seals one empty end frame for the peer, then marks this side finished.
// End cannot seal after Open has already set finished, so the notice is taken here.
func (s *Session) failLocked() error {
	if !s.finished && len(s.notice) == 0 {
		if frame, err := s.sealLocked(typeEnd, "", 0); err == nil {
			s.notice = frame
		}
	}
	s.finished = true
	return ErrRefused
}

// FailureNotice returns the end frame from a failed Open, once.
func FailureNotice(sess *Session) []byte {
	if sess == nil {
		return nil
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if len(sess.notice) == 0 {
		return nil
	}
	frame := append([]byte(nil), sess.notice...)
	sess.notice = nil
	return frame
}

// ResumeOffer is the dialer's type 0x05 message. It is authenticated with the resume key.
func ResumeOffer(sess *Session) ([]byte, error) {
	if sess == nil {
		return nil, ErrRefused
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.finished || sess.sendDir != dirDialer {
		return nil, ErrRefused
	}
	return sess.resumeMsg(typeResume), nil
}

// AcceptResume checks a resume message. now equal to deadline refuses and does not continue.
// A listener answers type 0x05 with type 0x06. A dialer consumes type 0x06 and returns a nil reply.
func AcceptResume(sess *Session, msg []byte, now, deadline time.Time) ([]byte, error) {
	if sess == nil {
		return nil, ErrRefused
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.finished || !now.Before(deadline) {
		return nil, ErrRefused
	}
	id, next, highest, mac, err := splitResume(msg)
	if err != nil {
		return nil, err
	}
	if id != sess.request || len(msg) < 2 {
		return nil, ErrRefused
	}
	if msg[1] != sessionWire(sess) {
		return nil, ErrVersion
	}
	sum := proofMAC(sess.resume, resumeInput(sessionWire(sess), msg[0], id, next, highest))
	if !hmac.Equal(sum, mac) {
		return nil, ErrRefused
	}
	want := byte(typeResume)
	var reply []byte
	if sess.sendDir == dirDialer {
		want = typeResume2
	}
	if msg[0] != want {
		return nil, ErrRefused
	}
	sess.applyAck(highest)
	if sess.sendDir == dirListener {
		reply = sess.resumeMsg(typeResume2)
	}
	return reply, nil
}

// Pending returns sealed frames the peer has not displayed, in order.
func Pending(sess *Session) [][]byte {
	if sess == nil {
		return nil
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	out := make([][]byte, 0)
	for seq := sess.peerAck + 1; seq < sess.nextSend; seq++ {
		if frame, ok := sess.sent[seq]; ok {
			out = append(out, frame)
		}
	}
	return out
}

// Highest is the highest sequence this side has displayed. Zero means none.
func Highest(sess *Session) uint64 {
	if sess == nil {
		return 0
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.highest
}

// Finished reports an end frame, a local key loss, or a local End.
func Finished(sess *Session) bool {
	if sess == nil {
		return true
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.finished
}

// NextSend is the next sequence this side will seal.
func NextSend(sess *Session) uint64 {
	if sess == nil {
		return 0
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.nextSend
}

func (s *Session) sealLocked(typ byte, plaintext string, ack uint64) ([]byte, error) {
	if s.finished {
		return nil, ErrFinished
	}
	if len(s.send) != chainBytes {
		return nil, ErrRefused
	}
	seq := s.nextSend
	mk, next := chainStep(s.send)
	defer clear(mk)
	plain := []byte(plaintext)
	gcm, err := gcmOf(mk)
	if err != nil {
		clear(next)
		return nil, err
	}
	header := make([]byte, chatHeader)
	header[0] = typ
	header[1] = sessionWire(s)
	binary.BigEndian.PutUint64(header[2:10], seq)
	binary.BigEndian.PutUint64(header[10:18], ack)
	binary.BigEndian.PutUint32(header[18:22], uint32(len(plain)+gcm.Overhead()))
	ct, err := sealGCM(mk, s.sendDir, seq, plain, header)
	if err != nil {
		clear(next)
		return nil, err
	}
	frame := append(header, ct...)
	if s.sent == nil {
		s.sent = make(map[uint64][]byte)
	}
	s.sent[seq] = append([]byte(nil), frame...)
	clear(s.send)
	s.send = next
	s.nextSend = seq + 1
	return frame, nil
}

func (s *Session) applyAck(ack uint64) {
	if ack == 0 || s.nextSend == 0 {
		return
	}
	last := s.nextSend - 1
	if ack > last || ack <= s.peerAck {
		return
	}
	s.peerAck = ack
	for seq := range s.sent {
		if seq <= ack {
			delete(s.sent, seq)
		}
	}
}

func newSession(sendDir byte, requestID, callerKey, targetKey string, shared []byte, key HandshakeKey) (*Session, error) {
	defer clear(shared)
	sendLabel, recvLabel := "surface-chain-dialer-v2", "surface-chain-listener-v2"
	if sendDir == dirListener {
		sendLabel, recvLabel = recvLabel, sendLabel
	}
	send, err := derive(shared, key[:], callerKey, targetKey, sendLabel)
	if err != nil {
		return nil, err
	}
	recv, err := derive(shared, key[:], callerKey, targetKey, recvLabel)
	if err != nil {
		clear(send)
		return nil, err
	}
	resume, err := derive(shared, key[:], callerKey, targetKey, "surface-resume-v2")
	if err != nil {
		clear(send)
		clear(recv)
		return nil, err
	}
	return &Session{
		request:  requestID,
		caller:   callerKey,
		target:   targetKey,
		sendDir:  sendDir,
		send:     send,
		recv:     recv,
		resume:   resume,
		nextSend: 1,
		nextRecv: 1,
		sent:     make(map[uint64][]byte),
		opened:   make(map[uint64][sha256.Size]byte),
		wire:     WireVersion,
	}, nil
}

func chainStep(chain []byte) (messageKey, next []byte) {
	messageKey = proofMAC(chain, []byte{chainMessage})
	next = proofMAC(chain, []byte{chainNext})
	return messageKey, next
}

func derive(shared, proof []byte, caller, target, label string) ([]byte, error) {
	return hkdf.Key(sha256.New, shared, proof, string(deriveInfo(label, caller, target)), chainBytes)
}

func deriveInfo(label, caller, target string) []byte {
	var out []byte
	out = appendLen(out, []byte(label))
	out = appendLen(out, []byte(caller))
	out = appendLen(out, []byte(target))
	return out
}

func newEph() (*ecdh.PrivateKey, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	eph := priv.PublicKey().Bytes()
	if len(eph) != 32 {
		return nil, nil, ErrRefused
	}
	return priv, eph, nil
}

func sharedSecret(priv *ecdh.PrivateKey, raw []byte) ([]byte, error) {
	if priv == nil {
		return nil, ErrRefused
	}
	remote, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, ErrRefused
	}
	return priv.ECDH(remote)
}

func handshake(typ byte, requestID, callerKey, targetKey, callerID, targetID string, dialerEph, listenerEph []byte, key HandshakeKey) []byte {
	var body []byte
	if typ == typeOffer {
		body = append([]byte{typ, WireVersion}, u16(requestID)...)
		body = append(body, u16(callerKey)...)
		body = append(body, dialerEph...)
	} else {
		body = append([]byte{typ, WireVersion}, listenerEph...)
	}
	mac := proofMAC(key[:], macInput(typ, requestID, callerKey, targetKey, callerID, targetID, dialerEph, listenerEph))
	return append(body, mac...)
}

func macInput(typ byte, requestID, callerKey, targetKey, callerID, targetID string, dialerEph, listenerEph []byte) []byte {
	var out []byte
	out = appendLen(out, []byte{typ})
	out = appendLen(out, []byte{WireVersion})
	out = appendLen(out, []byte(requestID))
	out = appendLen(out, []byte(callerKey))
	out = appendLen(out, []byte(targetKey))
	out = appendLen(out, []byte(callerID))
	out = appendLen(out, []byte(targetID))
	out = appendLen(out, dialerEph)
	out = appendLen(out, listenerEph)
	return out
}

func appendLen(dst, field []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(field)))
	dst = append(dst, n[:]...)
	return append(dst, field...)
}

func proofMAC(key, input []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(input)
	return m.Sum(nil)
}

func u16(s string) []byte {
	b := make([]byte, 2+len(s))
	binary.BigEndian.PutUint16(b[:2], uint16(len(s)))
	copy(b[2:], s)
	return b
}

// OfferNames returns the request id and caller key carried in a type 0x01 message.
func OfferNames(msg []byte) (requestID, callerKey string, err error) {
	if err := checkWire(msg); err != nil {
		return "", "", err
	}
	if msg[0] != typeOffer || len(msg) < 2+2 {
		return "", "", ErrRefused
	}
	idLen := int(binary.BigEndian.Uint16(msg[2:4]))
	if len(msg) < 4+idLen+2 {
		return "", "", ErrRefused
	}
	keyLen := int(binary.BigEndian.Uint16(msg[4+idLen : 6+idLen]))
	if len(msg) < 6+idLen+keyLen {
		return "", "", ErrRefused
	}
	return string(msg[4 : 4+idLen]), string(msg[6+idLen : 6+idLen+keyLen]), nil
}

func splitOffer(msg []byte) (eph, mac []byte, err error) {
	if err := checkWire(msg); err != nil {
		return nil, nil, err
	}
	if msg[1] != WireVersion {
		return nil, nil, ErrRefused
	}
	if len(msg) < 2+2+2+32+32 || msg[0] != typeOffer {
		return nil, nil, ErrRefused
	}
	idLen := int(binary.BigEndian.Uint16(msg[2:4]))
	if len(msg) < 4+idLen+2 {
		return nil, nil, ErrRefused
	}
	keyLen := int(binary.BigEndian.Uint16(msg[4+idLen : 6+idLen]))
	rest := 6 + idLen + keyLen
	if len(msg) != rest+32+32 {
		return nil, nil, ErrRefused
	}
	return msg[rest : rest+32], msg[rest+32:], nil
}

func splitReply(msg []byte) (eph, mac []byte, err error) {
	if err := checkWire(msg); err != nil {
		return nil, nil, err
	}
	if msg[1] != WireVersion {
		return nil, nil, ErrRefused
	}
	if len(msg) != 2+32+32 || msg[0] != typeReply {
		return nil, nil, ErrRefused
	}
	return msg[2:34], msg[34:], nil
}

func parseChat(frame []byte) (typ byte, seq, ack uint64, ct []byte, err error) {
	if err := checkWire(frame); err != nil {
		return 0, 0, 0, nil, err
	}
	if len(frame) < chatHeader {
		return 0, 0, 0, nil, ErrRefused
	}
	n := binary.BigEndian.Uint32(frame[18:22])
	if uint32(len(frame)-chatHeader) != n {
		return 0, 0, 0, nil, ErrRefused
	}
	return frame[0], binary.BigEndian.Uint64(frame[2:10]), binary.BigEndian.Uint64(frame[10:18]), frame[chatHeader:], nil
}

func checkWire(msg []byte) error {
	if len(msg) < 2 {
		return ErrRefused
	}
	if !liveWire(msg[1]) {
		return ErrVersion
	}
	return nil
}

func (s *Session) resumeMsg(typ byte) []byte {
	wire := sessionWire(s)
	body := resumeHeadWire(wire, typ, s.request, s.nextSend, s.highest)
	mac := proofMAC(s.resume, resumeInput(wire, typ, s.request, s.nextSend, s.highest))
	return append(body, mac...)
}

func resumeHeadWire(wire, typ byte, requestID string, next, highest uint64) []byte {
	body := append([]byte{typ, wire}, u16(requestID)...)
	tail := make([]byte, 16)
	binary.BigEndian.PutUint64(tail[:8], next)
	binary.BigEndian.PutUint64(tail[8:], highest)
	return append(body, tail...)
}

func resumeInput(wire, typ byte, requestID string, next, highest uint64) []byte {
	out := []byte{typ, wire}
	out = append(out, requestID...)
	tail := make([]byte, 16)
	binary.BigEndian.PutUint64(tail[:8], next)
	binary.BigEndian.PutUint64(tail[8:], highest)
	return append(out, tail...)
}

func splitResume(msg []byte) (id string, next, highest uint64, mac []byte, err error) {
	if err := checkWire(msg); err != nil {
		return "", 0, 0, nil, err
	}
	if len(msg) < 2+2+16+32 {
		return "", 0, 0, nil, ErrRefused
	}
	idLen := int(binary.BigEndian.Uint16(msg[2:4]))
	if len(msg) != 4+idLen+16+32 {
		return "", 0, 0, nil, ErrRefused
	}
	id = string(msg[4 : 4+idLen])
	next = binary.BigEndian.Uint64(msg[4+idLen : 12+idLen])
	highest = binary.BigEndian.Uint64(msg[12+idLen : 20+idLen])
	mac = msg[20+idLen:]
	return id, next, highest, mac, nil
}

func sealGCM(key []byte, dir byte, seq uint64, plain, aad []byte) ([]byte, error) {
	gcm, err := gcmOf(key)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce(dir, seq), plain, aad), nil
}

func openGCM(key []byte, dir byte, seq uint64, ct, aad []byte) (string, error) {
	gcm, err := gcmOf(key)
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, nonce(dir, seq), ct, aad)
	if err != nil {
		return "", ErrRefused
	}
	return string(plain), nil
}

func gcmOf(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func nonce(dir byte, seq uint64) []byte {
	n := make([]byte, 12)
	n[0] = dir
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

func otherDir(dir byte) byte {
	if dir == dirDialer {
		return dirListener
	}
	return dirDialer
}
