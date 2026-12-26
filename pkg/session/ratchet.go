package session

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
)

const (
	defaultMaxSkip          = 256
	defaultMaxStoredSkipped = 1024
	ratchetRKInfo           = "surface-dr-rk-v1"
	ratchetMsgInfo          = "surface-dr-msg-v1"
	ratchetHeaderSize       = 40
	chainKeyMessage         = 0x01
	chainKeyNext            = 0x02
)

// ErrMaxSkipExceeded is returned when a message counter gap is larger than MaxSkip.
// The ratchet state is left unchanged and later in-order messages still decrypt.
var ErrMaxSkipExceeded = errors.New("max skip exceeded")

// ErrTooManySkippedKeys is returned when storing another skipped message key would exceed MaxStoredSkipped.
var ErrTooManySkippedKeys = errors.New("too many skipped keys")

// RatchetConfig sets skip bounds and associated data for a Double Ratchet.
type RatchetConfig struct {
	MaxSkip          int
	MaxStoredSkipped int
	AssociatedData   []byte
}

// RatchetHeader is the authenticated Double Ratchet header {DH, PN, N}.
type RatchetHeader struct {
	DH [32]byte
	PN uint32
	N  uint32
}

// Canonical encodes the header as DH || PN || N in big-endian.
func (h RatchetHeader) Canonical() []byte {
	out := make([]byte, ratchetHeaderSize)
	copy(out[:32], h.DH[:])
	binary.BigEndian.PutUint32(out[32:36], h.PN)
	binary.BigEndian.PutUint32(out[36:40], h.N)
	return out
}

// RatchetMessage is one Double Ratchet ciphertext plus its header.
type RatchetMessage struct {
	Header     RatchetHeader
	Ciphertext []byte
}

type skippedKey struct {
	dh [32]byte
	n  uint32
}

// Ratchet is one Double Ratchet session. Message keys are deleted after use.
type Ratchet struct {
	mu       sync.Mutex
	dhs      *ecdh.PrivateKey
	dhr      []byte
	rk       []byte
	cks      []byte
	ckr      []byte
	ns       uint32
	nr       uint32
	pn       uint32
	skipped  map[skippedKey][]byte
	ad       []byte
	maxSkip  int
	maxStore int
}

// InitAliceRatchet starts the initiator ratchet. bobRatchetPub is Bob's signed prekey.
func InitAliceRatchet(sharedSecret []byte, bobRatchetPub *ecdh.PublicKey, ad []byte, cfg RatchetConfig) (*Ratchet, error) {
	if len(sharedSecret) != 32 || bobRatchetPub == nil {
		return nil, ErrRefused
	}
	dhs, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dhOut, err := dhs.ECDH(bobRatchetPub)
	if err != nil {
		return nil, ErrRefused
	}
	defer clear(dhOut)
	rk, cks, err := kdfRK(sharedSecret, dhOut)
	if err != nil {
		return nil, err
	}
	return newRatchet(dhs, bobRatchetPub.Bytes(), rk, cks, nil, ad, cfg), nil
}

// InitBobRatchet starts the responder ratchet. bobRatchet is Bob's signed prekey pair.
func InitBobRatchet(sharedSecret []byte, bobRatchet *ecdh.PrivateKey, ad []byte, cfg RatchetConfig) (*Ratchet, error) {
	if len(sharedSecret) != 32 || bobRatchet == nil {
		return nil, ErrRefused
	}
	copied, err := copyPrivate(bobRatchet)
	if err != nil {
		return nil, err
	}
	rk := append([]byte(nil), sharedSecret...)
	return newRatchet(copied, nil, rk, nil, nil, ad, cfg), nil
}

func newRatchet(dhs *ecdh.PrivateKey, dhr, rk, cks, ckr, ad []byte, cfg RatchetConfig) *Ratchet {
	maxSkip := cfg.MaxSkip
	if maxSkip <= 0 {
		maxSkip = defaultMaxSkip
	}
	maxStore := cfg.MaxStoredSkipped
	if maxStore <= 0 {
		maxStore = defaultMaxStoredSkipped
	}
	return &Ratchet{
		dhs:      dhs,
		dhr:      append([]byte(nil), dhr...),
		rk:       append([]byte(nil), rk...),
		cks:      append([]byte(nil), cks...),
		ckr:      append([]byte(nil), ckr...),
		skipped:  make(map[skippedKey][]byte),
		ad:       append([]byte(nil), ad...),
		maxSkip:  maxSkip,
		maxStore: maxStore,
	}
}

// Encrypt seals plaintext with the next sending-chain message key.
func (r *Ratchet) Encrypt(plaintext []byte) (RatchetMessage, error) {
	if r == nil {
		return RatchetMessage{}, ErrRefused
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dhs == nil || len(r.cks) != 32 {
		return RatchetMessage{}, ErrRefused
	}
	mk, next := kdfCK(r.cks)
	defer clear(mk)
	header := RatchetHeader{PN: r.pn, N: r.ns}
	copy(header.DH[:], r.dhs.PublicKey().Bytes())
	ct, err := sealRatchet(mk, plaintext, r.aad(header))
	if err != nil {
		clear(next)
		return RatchetMessage{}, err
	}
	clear(r.cks)
	r.cks = next
	r.ns++
	return RatchetMessage{Header: header, Ciphertext: ct}, nil
}

// Decrypt opens a Double Ratchet message. A gap larger than MaxSkip returns
// [ErrMaxSkipExceeded] and leaves the ratchet unchanged.
func (r *Ratchet) Decrypt(msg RatchetMessage) ([]byte, error) {
	if r == nil {
		return nil, ErrRefused
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	next, plain, err := r.decryptLocked(msg)
	if err != nil {
		return nil, err
	}
	r.replaceLocked(next)
	return plain, nil
}

func (r *Ratchet) decryptLocked(msg RatchetMessage) (*Ratchet, []byte, error) {
	work := r.cloneLocked()
	if mk, ok := work.takeSkipped(msg.Header); ok {
		defer clear(mk)
		plain, err := openRatchet(mk, msg.Ciphertext, work.aad(msg.Header))
		if err != nil {
			work.zeroizeLocked()
			return nil, nil, err
		}
		return work, plain, nil
	}
	if !keysEqual(msg.Header.DH[:], work.dhr) {
		if err := work.skipLocked(msg.Header.PN); err != nil {
			work.zeroizeLocked()
			return nil, nil, err
		}
		if err := work.dhRatchetLocked(msg.Header.DH[:]); err != nil {
			work.zeroizeLocked()
			return nil, nil, err
		}
	}
	if err := work.skipLocked(msg.Header.N); err != nil {
		work.zeroizeLocked()
		return nil, nil, err
	}
	if len(work.ckr) != 32 {
		work.zeroizeLocked()
		return nil, nil, ErrRefused
	}
	mk, nextCK := kdfCK(work.ckr)
	defer clear(mk)
	plain, err := openRatchet(mk, msg.Ciphertext, work.aad(msg.Header))
	if err != nil {
		clear(nextCK)
		work.zeroizeLocked()
		return nil, nil, err
	}
	clear(work.ckr)
	work.ckr = nextCK
	work.nr++
	return work, plain, nil
}

func (r *Ratchet) skipLocked(until uint32) error {
	if r.nr > until {
		return ErrRefused
	}
	gap := until - r.nr
	if int(gap) > r.maxSkip {
		return ErrMaxSkipExceeded
	}
	if len(r.ckr) == 0 {
		if gap == 0 {
			return nil
		}
		return ErrRefused
	}
	if len(r.skipped)+int(gap) > r.maxStore {
		return ErrTooManySkippedKeys
	}
	for r.nr < until {
		mk, next := kdfCK(r.ckr)
		var dh [32]byte
		copy(dh[:], r.dhr)
		r.skipped[skippedKey{dh: dh, n: r.nr}] = mk
		clear(r.ckr)
		r.ckr = next
		r.nr++
	}
	return nil
}

func (r *Ratchet) dhRatchetLocked(remote []byte) error {
	if err := checkX25519(remote); err != nil {
		return err
	}
	pub, err := ecdh.X25519().NewPublicKey(remote)
	if err != nil {
		return ErrRefused
	}
	r.pn = r.ns
	r.ns = 0
	r.nr = 0
	clear(r.dhr)
	r.dhr = append([]byte(nil), remote...)
	dhRecv, err := r.dhs.ECDH(pub)
	if err != nil {
		return ErrRefused
	}
	rk, ckr, err := kdfRK(r.rk, dhRecv)
	clear(dhRecv)
	if err != nil {
		return err
	}
	clear(r.rk)
	clear(r.ckr)
	r.rk = rk
	r.ckr = ckr
	clear(r.cks)
	r.cks = nil
	nextDHs, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	clearPrivate(r.dhs)
	r.dhs = nextDHs
	dhSend, err := r.dhs.ECDH(pub)
	if err != nil {
		return ErrRefused
	}
	rk, cks, err := kdfRK(r.rk, dhSend)
	clear(dhSend)
	if err != nil {
		return err
	}
	clear(r.rk)
	r.rk = rk
	r.cks = cks
	return nil
}

func (r *Ratchet) takeSkipped(header RatchetHeader) ([]byte, bool) {
	key := skippedKey{dh: header.DH, n: header.N}
	mk, ok := r.skipped[key]
	if !ok {
		return nil, false
	}
	delete(r.skipped, key)
	return mk, true
}

func (r *Ratchet) aad(header RatchetHeader) []byte {
	canon := header.Canonical()
	out := make([]byte, 0, len(r.ad)+len(canon))
	out = append(out, r.ad...)
	out = append(out, canon...)
	return out
}

func (r *Ratchet) cloneLocked() *Ratchet {
	dhs, err := copyPrivate(r.dhs)
	if err != nil {
		dhs = r.dhs
	}
	out := &Ratchet{
		dhs:      dhs,
		dhr:      append([]byte(nil), r.dhr...),
		rk:       append([]byte(nil), r.rk...),
		cks:      append([]byte(nil), r.cks...),
		ckr:      append([]byte(nil), r.ckr...),
		ns:       r.ns,
		nr:       r.nr,
		pn:       r.pn,
		skipped:  make(map[skippedKey][]byte, len(r.skipped)),
		ad:       append([]byte(nil), r.ad...),
		maxSkip:  r.maxSkip,
		maxStore: r.maxStore,
	}
	for k, mk := range r.skipped {
		out.skipped[k] = append([]byte(nil), mk...)
	}
	return out
}

func (r *Ratchet) replaceLocked(next *Ratchet) {
	if r.dhs != next.dhs {
		clearPrivate(r.dhs)
	}
	r.zeroizeSecretsLocked()
	r.dhs = next.dhs
	r.dhr = next.dhr
	r.rk = next.rk
	r.cks = next.cks
	r.ckr = next.ckr
	r.ns = next.ns
	r.nr = next.nr
	r.pn = next.pn
	r.skipped = next.skipped
}

func (r *Ratchet) zeroizeSecretsLocked() {
	clear(r.dhr)
	clear(r.rk)
	clear(r.cks)
	clear(r.ckr)
	for k, mk := range r.skipped {
		clear(mk)
		delete(r.skipped, k)
	}
}

func (r *Ratchet) zeroizeLocked() {
	r.zeroizeSecretsLocked()
	clearPrivate(r.dhs)
}

func kdfRK(rootKey, dhOut []byte) (newRoot, chainKey []byte, err error) {
	if len(rootKey) != 32 || len(dhOut) != 32 {
		return nil, nil, ErrRefused
	}
	okm, err := hkdf.Key(sha256.New, dhOut, rootKey, ratchetRKInfo, 64)
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(nil), okm[:32]...), append([]byte(nil), okm[32:]...), nil
}

func kdfCK(chainKey []byte) (messageKey, nextChainKey []byte) {
	return hmacSHA256(chainKey, []byte{chainKeyMessage}), hmacSHA256(chainKey, []byte{chainKeyNext})
}

func hmacSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(msg)
	return m.Sum(nil)
}

func sealRatchet(messageKey, plaintext, aad []byte) ([]byte, error) {
	key, nonce, err := messageAEAD(messageKey)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

func openRatchet(messageKey, ciphertext, aad []byte) ([]byte, error) {
	key, nonce, err := messageAEAD(messageKey)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrRefused
	}
	return plain, nil
}

func messageAEAD(messageKey []byte) (key, nonce []byte, err error) {
	if len(messageKey) != 32 {
		return nil, nil, ErrRefused
	}
	okm, err := hkdf.Key(sha256.New, messageKey, nil, ratchetMsgInfo, 44)
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(nil), okm[:32]...), append([]byte(nil), okm[32:]...), nil
}
