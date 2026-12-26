package session

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sort"
	"sync"
)

const (
	x25519Size     = 32
	ed25519PubSize = ed25519.PublicKeySize
	ed25519SigSize = ed25519.SignatureSize

	x3dhInfo   = "surface-x3dh-v1"
	x3dhPQInfo = "surface-x3dh-v1-pq"
	spkLabel   = "surface-spk-v1"
	pqPKLabel  = "surface-pqpk-v1"
	pqxdhInfo  = "surface-pqxdh-v1"
)

var (
	// ErrInvalidPreKeySignature is returned when a signed prekey signature does not verify.
	ErrInvalidPreKeySignature = errors.New("invalid prekey signature")
	// ErrUnknownPreKey is returned when a signed or one-time prekey id is not held.
	ErrUnknownPreKey = errors.New("unknown prekey")
	// ErrOneTimePreKeyReused is returned when a one-time prekey id is presented after it was consumed.
	ErrOneTimePreKeyReused = errors.New("one-time prekey reused")
	// ErrInvalidPQPreKeySignature is returned when a signed ML-KEM-1024 prekey signature does not verify.
	ErrInvalidPQPreKeySignature = errors.New("invalid pq prekey signature")
	// ErrInvalidPQPreKey is returned when an ML-KEM-1024 encapsulation key is malformed.
	ErrInvalidPQPreKey = errors.New("invalid pq prekey")
	// ErrPQRequired is returned when a handshake requires a signed ML-KEM-1024 prekey and the bundle has none.
	ErrPQRequired = errors.New("post-quantum prekey required")
)

// Identity is a local X25519 identity key plus the Ed25519 key that signs prekeys.
// The X25519 public key is the Q4 peer identity ([PublicText]).
type Identity struct {
	priv *ecdh.PrivateKey
	sign ed25519.PrivateKey
}

// GenerateIdentity returns a fresh X25519 identity and Ed25519 signing key.
func GenerateIdentity() (*Identity, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	_, sign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{priv: priv, sign: sign}, nil
}

// IdentityFromSeeds rebuilds an identity from a 32-byte X25519 seed and a 32-byte Ed25519 seed.
func IdentityFromSeeds(dhSeed, signSeed []byte) (*Identity, error) {
	if len(dhSeed) != x25519Size || len(signSeed) != ed25519.SeedSize {
		return nil, ErrRefused
	}
	priv, err := ecdh.X25519().NewPrivateKey(dhSeed)
	if err != nil {
		return nil, ErrRefused
	}
	return &Identity{priv: priv, sign: ed25519.NewKeyFromSeed(signSeed)}, nil
}

// IdentityFromKeys rebuilds an identity from an existing X25519 private key and an Ed25519 signing key.
func IdentityFromKeys(priv *ecdh.PrivateKey, sign ed25519.PrivateKey) (*Identity, error) {
	if priv == nil || len(sign) != ed25519.PrivateKeySize {
		return nil, ErrRefused
	}
	return &Identity{priv: priv, sign: append(ed25519.PrivateKey(nil), sign...)}, nil
}

// PublicKey is the 32-byte X25519 identity public key.
func (id *Identity) PublicKey() []byte {
	if id == nil || id.priv == nil {
		return nil
	}
	return append([]byte(nil), id.priv.PublicKey().Bytes()...)
}

// SignPublicKey is the 32-byte Ed25519 public key that verifies signed prekeys.
func (id *Identity) SignPublicKey() []byte {
	if id == nil || len(id.sign) != ed25519.PrivateKeySize {
		return nil
	}
	return append([]byte(nil), id.sign.Public().(ed25519.PublicKey)...)
}

// PrivateKey is the local X25519 identity private key.
func (id *Identity) PrivateKey() *ecdh.PrivateKey {
	if id == nil {
		return nil
	}
	return id.priv
}

// SignPrivateKey is the Ed25519 private key that signs prekeys.
func (id *Identity) SignPrivateKey() ed25519.PrivateKey {
	if id == nil || len(id.sign) != ed25519.PrivateKeySize {
		return nil
	}
	return append(ed25519.PrivateKey(nil), id.sign...)
}

// PreKeyBundle is the published X3DH material for one responder.
// PQPreKey, when present, is a signed ML-KEM-1024 encapsulation key for PQXDH.
type PreKeyBundle struct {
	IdentityKey     []byte
	IdentitySignKey []byte
	SignedPreKeyID  uint32
	SignedPreKey    []byte
	SignedPreKeySig []byte
	OneTimePreKeyID uint32
	OneTimePreKey   []byte
	PQPreKeyID      uint32
	PQPreKey        []byte
	PQPreKeySig     []byte
}

// HasOneTimePreKey reports whether the bundle carries a one-time prekey.
func (b PreKeyBundle) HasOneTimePreKey() bool {
	return len(b.OneTimePreKey) == x25519Size
}

// HasPQPreKey reports whether the bundle carries a signed ML-KEM-1024 prekey.
func (b PreKeyBundle) HasPQPreKey() bool {
	return b.PQPreKeyID != 0 && len(b.PQPreKey) == pqPreKeySize && len(b.PQPreKeySig) == ed25519SigSize
}

// OneTimePreKey is one unused one-time prekey published with a bundle.
type OneTimePreKey struct {
	ID        uint32
	PublicKey []byte
}

// PreKeyStore holds a responder's identity, signed prekeys, and unused one-time prekeys.
type PreKeyStore struct {
	mu        sync.Mutex
	identity  *Identity
	signed    map[uint32]*ecdh.PrivateKey
	currentSP uint32
	oneTime   map[uint32]*ecdh.PrivateKey
	consumed  map[uint32]struct{}
	nextOPK   uint32
	nextSPK   uint32
	pqSigned  map[uint32]*mlkem.DecapsulationKey1024
	currentPQ uint32
	nextPQ    uint32
}

// NewPreKeyStore returns an empty store for identity. Call [PreKeyStore.RotateSignedPreKey]
// and [PreKeyStore.GenerateOneTimePreKeys] before publishing a bundle.
func NewPreKeyStore(identity *Identity) (*PreKeyStore, error) {
	if identity == nil || identity.priv == nil || len(identity.sign) != ed25519.PrivateKeySize {
		return nil, ErrRefused
	}
	return &PreKeyStore{
		identity: identity,
		signed:   make(map[uint32]*ecdh.PrivateKey),
		oneTime:  make(map[uint32]*ecdh.PrivateKey),
		consumed: make(map[uint32]struct{}),
		nextOPK:  1,
		nextSPK:  1,
		pqSigned: make(map[uint32]*mlkem.DecapsulationKey1024),
		nextPQ:   1,
	}, nil
}

// RotateSignedPreKey generates a new signed prekey and keeps the previous private key.
func (s *PreKeyStore) RotateSignedPreKey() (uint32, error) {
	if s == nil {
		return 0, ErrRefused
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextSPK
	s.nextSPK++
	s.signed[id] = priv
	s.currentSP = id
	return id, nil
}

// GenerateOneTimePreKeys adds n unused one-time prekeys.
func (s *PreKeyStore) GenerateOneTimePreKeys(n int) error {
	if s == nil || n < 0 {
		return ErrRefused
	}
	keys := make([]*ecdh.PrivateKey, n)
	for i := 0; i < n; i++ {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		keys[i] = priv
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, priv := range keys {
		id := s.nextOPK
		s.nextOPK++
		s.oneTime[id] = priv
	}
	return nil
}

// Bundle returns the current signed prekey and, when one remains, one unused one-time prekey.
// Publishing a bundle does not consume the one-time prekey.
func (s *PreKeyStore) Bundle() (PreKeyBundle, error) {
	if s == nil {
		return PreKeyBundle{}, ErrRefused
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.identity == nil || s.currentSP == 0 {
		return PreKeyBundle{}, ErrRefused
	}
	spk := s.signed[s.currentSP]
	if spk == nil {
		return PreKeyBundle{}, ErrUnknownPreKey
	}
	bundle := PreKeyBundle{
		IdentityKey:     s.identity.PublicKey(),
		IdentitySignKey: s.identity.SignPublicKey(),
		SignedPreKeyID:  s.currentSP,
		SignedPreKey:    append([]byte(nil), spk.PublicKey().Bytes()...),
	}
	sig, err := signPreKey(s.identity, bundle.SignedPreKeyID, bundle.SignedPreKey)
	if err != nil {
		return PreKeyBundle{}, err
	}
	bundle.SignedPreKeySig = sig
	for id, priv := range s.oneTime {
		if bundle.OneTimePreKey == nil || id < bundle.OneTimePreKeyID {
			bundle.OneTimePreKeyID = id
			bundle.OneTimePreKey = append([]byte(nil), priv.PublicKey().Bytes()...)
		}
	}
	if err := attachPQPreKeyLocked(s, &bundle); err != nil {
		return PreKeyBundle{}, err
	}
	return bundle, nil
}

// UnusedOneTimePreKeys returns every unused one-time prekey public key.
// Publishing these keys does not consume them.
func (s *PreKeyStore) UnusedOneTimePreKeys() []OneTimePreKey {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]OneTimePreKey, 0, len(s.oneTime))
	for id, priv := range s.oneTime {
		if priv == nil {
			continue
		}
		out = append(out, OneTimePreKey{ID: id, PublicKey: append([]byte(nil), priv.PublicKey().Bytes()...)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// PublishMaterial returns the current signed-prekey bundle without a one-time
// prekey, plus every unused one-time prekey public key.
func (s *PreKeyStore) PublishMaterial() (PreKeyBundle, []OneTimePreKey, error) {
	bundle, err := s.Bundle()
	if err != nil {
		return PreKeyBundle{}, nil, err
	}
	bundle.OneTimePreKeyID = 0
	bundle.OneTimePreKey = nil
	return bundle, s.UnusedOneTimePreKeys(), nil
}

// X3DHOptions configures [InitiateX3DH], [RespondX3DH], [InitiatePQXDH], and [RespondPQXDH].
type X3DHOptions struct {
	// OptionalPQSecret is the local S09 PQ shared-secret slot. It is never placed on the wire.
	// [InitiatePQXDH] ignores this field and performs ML-KEM-1024 encapsulation itself.
	OptionalPQSecret []byte
	// PQCiphertext is the optional opaque KEM ciphertext carried on the initial message.
	PQCiphertext []byte
	// FirstPlaintext is the first Double Ratchet payload carried in the initial message.
	FirstPlaintext []byte
	// MaxSkip and MaxStoredSkipped override the ratchet defaults when non-zero.
	MaxSkip          int
	MaxStoredSkipped int
	// AllowClassicFallback lets [InitiatePQXDH] and [RespondPQXDH] complete classic
	// X25519-only X3DH when the peer bundle or initial message has no PQ prekey.
	// The result then sets DowngradedToClassic and a non-empty Warning.
	AllowClassicFallback bool
}

// X3DHInitialMessage is Alice's first message to an offline Bob.
// PQCiphertext may carry an opaque KEM ciphertext. The PQ shared secret is never included.
type X3DHInitialMessage struct {
	IdentityKey      []byte
	EphemeralKey     []byte
	SignedPreKeyID   uint32
	OneTimePreKeyID  uint32
	HasOneTimePreKey bool
	Payload          RatchetMessage
	PQPreKeyID       uint32
	PQCiphertext     []byte
}

// X3DHNegotiation reports whether a handshake used hybrid PQXDH or classic X3DH.
type X3DHNegotiation struct {
	UsedPQ              bool
	DowngradedToClassic bool
	Warning             string
}

// InitiateX3DH verifies bobBundle, derives the X3DH secret, and starts Alice's Double Ratchet.
func InitiateX3DH(alice *Identity, bobBundle PreKeyBundle, opts X3DHOptions) (*X3DHInitialMessage, *Ratchet, error) {
	if alice == nil || alice.priv == nil {
		return nil, nil, ErrRefused
	}
	if err := VerifyPreKeyBundle(bobBundle); err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sk, ad, err := x3dhAlice(alice.priv, eph, bobBundle, opts.OptionalPQSecret)
	if err != nil {
		return nil, nil, err
	}
	defer clear(sk)
	spk, err := ecdh.X25519().NewPublicKey(bobBundle.SignedPreKey)
	if err != nil {
		return nil, nil, ErrRefused
	}
	ratchet, err := InitAliceRatchet(sk, spk, ad, RatchetConfig{
		MaxSkip:          opts.MaxSkip,
		MaxStoredSkipped: opts.MaxStoredSkipped,
	})
	if err != nil {
		return nil, nil, err
	}
	payload, err := ratchet.Encrypt(opts.FirstPlaintext)
	if err != nil {
		return nil, nil, err
	}
	msg := &X3DHInitialMessage{
		IdentityKey:    alice.PublicKey(),
		EphemeralKey:   append([]byte(nil), eph.PublicKey().Bytes()...),
		SignedPreKeyID: bobBundle.SignedPreKeyID,
		Payload:        payload,
		PQCiphertext:   append([]byte(nil), opts.PQCiphertext...),
	}
	if bobBundle.HasOneTimePreKey() {
		msg.HasOneTimePreKey = true
		msg.OneTimePreKeyID = bobBundle.OneTimePreKeyID
	}
	return msg, ratchet, nil
}

// RespondX3DH recomputes the X3DH secret, consumes a one-time prekey at most once,
// starts Bob's Double Ratchet, and decrypts the initial payload.
func RespondX3DH(store *PreKeyStore, msg *X3DHInitialMessage, opts X3DHOptions) ([]byte, *Ratchet, error) {
	if store == nil || msg == nil {
		return nil, nil, ErrRefused
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.identity == nil || store.identity.priv == nil {
		return nil, nil, ErrRefused
	}
	if err := checkX25519(msg.IdentityKey); err != nil {
		return nil, nil, err
	}
	if err := checkX25519(msg.EphemeralKey); err != nil {
		return nil, nil, err
	}
	spk := store.signed[msg.SignedPreKeyID]
	if spk == nil {
		return nil, nil, ErrUnknownPreKey
	}
	var opk *ecdh.PrivateKey
	if msg.HasOneTimePreKey {
		if _, used := store.consumed[msg.OneTimePreKeyID]; used {
			return nil, nil, ErrOneTimePreKeyReused
		}
		opk = store.oneTime[msg.OneTimePreKeyID]
		if opk == nil {
			return nil, nil, ErrUnknownPreKey
		}
	}
	sk, ad, err := x3dhBob(store.identity.priv, spk, opk, msg, opts.OptionalPQSecret)
	if err != nil {
		return nil, nil, err
	}
	defer clear(sk)
	ratchet, err := InitBobRatchet(sk, spk, ad, RatchetConfig{})
	if err != nil {
		return nil, nil, err
	}
	plain, err := ratchet.Decrypt(msg.Payload)
	if err != nil {
		return nil, nil, err
	}
	if msg.HasOneTimePreKey {
		delete(store.oneTime, msg.OneTimePreKeyID)
		store.consumed[msg.OneTimePreKeyID] = struct{}{}
		clearPrivate(opk)
	}
	return plain, ratchet, nil
}

// VerifyPreKeyBundle checks key lengths and the signed-prekey signature.
func VerifyPreKeyBundle(bundle PreKeyBundle) error {
	if err := checkX25519(bundle.IdentityKey); err != nil {
		return err
	}
	if len(bundle.IdentitySignKey) != ed25519PubSize {
		return ErrRefused
	}
	if err := checkX25519(bundle.SignedPreKey); err != nil {
		return err
	}
	if len(bundle.SignedPreKeySig) != ed25519SigSize {
		return ErrInvalidPreKeySignature
	}
	if bundle.HasOneTimePreKey() {
		if err := checkX25519(bundle.OneTimePreKey); err != nil {
			return err
		}
	} else if len(bundle.OneTimePreKey) != 0 {
		return ErrRefused
	}
	payload := signedPreKeyPayload(bundle.IdentityKey, bundle.IdentitySignKey, bundle.SignedPreKeyID, bundle.SignedPreKey)
	if !ed25519.Verify(ed25519.PublicKey(bundle.IdentitySignKey), payload, bundle.SignedPreKeySig) {
		return ErrInvalidPreKeySignature
	}
	return verifyPQPreKey(bundle)
}

// VerifyBundle checks key lengths and signed-prekey signatures, including an optional PQ prekey.
func VerifyBundle(bundle PreKeyBundle) error {
	return VerifyPreKeyBundle(bundle)
}

func signPreKey(id *Identity, spkID uint32, spk []byte) ([]byte, error) {
	if id == nil || len(id.sign) != ed25519.PrivateKeySize {
		return nil, ErrRefused
	}
	payload := signedPreKeyPayload(id.PublicKey(), id.SignPublicKey(), spkID, spk)
	return ed25519.Sign(id.sign, payload), nil
}

func signedPreKeyPayload(identityKey, signKey []byte, spkID uint32, spk []byte) []byte {
	out := make([]byte, 0, len(spkLabel)+x25519Size+ed25519PubSize+4+x25519Size)
	out = append(out, spkLabel...)
	out = append(out, identityKey...)
	out = append(out, signKey...)
	var id [4]byte
	binary.BigEndian.PutUint32(id[:], spkID)
	out = append(out, id[:]...)
	out = append(out, spk...)
	return out
}

func x3dhAlice(aliceIK, eph *ecdh.PrivateKey, bundle PreKeyBundle, pq []byte) (sk, ad []byte, err error) {
	spk, err := ecdh.X25519().NewPublicKey(bundle.SignedPreKey)
	if err != nil {
		return nil, nil, ErrRefused
	}
	bobIK, err := ecdh.X25519().NewPublicKey(bundle.IdentityKey)
	if err != nil {
		return nil, nil, ErrRefused
	}
	dh1, err := aliceIK.ECDH(spk)
	if err != nil {
		return nil, nil, ErrRefused
	}
	defer clear(dh1)
	dh2, err := eph.ECDH(bobIK)
	if err != nil {
		return nil, nil, ErrRefused
	}
	defer clear(dh2)
	dh3, err := eph.ECDH(spk)
	if err != nil {
		return nil, nil, ErrRefused
	}
	defer clear(dh3)
	var dh4 []byte
	if bundle.HasOneTimePreKey() {
		opk, err := ecdh.X25519().NewPublicKey(bundle.OneTimePreKey)
		if err != nil {
			return nil, nil, ErrRefused
		}
		dh4, err = eph.ECDH(opk)
		if err != nil {
			return nil, nil, ErrRefused
		}
		defer clear(dh4)
	}
	sk, err = deriveX3DHSecret(dh1, dh2, dh3, dh4, pq)
	if err != nil {
		return nil, nil, err
	}
	ad = associatedData(aliceIK.PublicKey().Bytes(), bundle.IdentityKey)
	return sk, ad, nil
}

func x3dhBob(bobIK, spk, opk *ecdh.PrivateKey, msg *X3DHInitialMessage, pqSecret []byte) (sk, ad []byte, err error) {
	aliceIK, err := ecdh.X25519().NewPublicKey(msg.IdentityKey)
	if err != nil {
		return nil, nil, ErrRefused
	}
	eph, err := ecdh.X25519().NewPublicKey(msg.EphemeralKey)
	if err != nil {
		return nil, nil, ErrRefused
	}
	dh1, err := spk.ECDH(aliceIK)
	if err != nil {
		return nil, nil, ErrRefused
	}
	defer clear(dh1)
	dh2, err := bobIK.ECDH(eph)
	if err != nil {
		return nil, nil, ErrRefused
	}
	defer clear(dh2)
	dh3, err := spk.ECDH(eph)
	if err != nil {
		return nil, nil, ErrRefused
	}
	defer clear(dh3)
	var dh4 []byte
	if msg.HasOneTimePreKey {
		if opk == nil {
			return nil, nil, ErrUnknownPreKey
		}
		dh4, err = opk.ECDH(eph)
		if err != nil {
			return nil, nil, ErrRefused
		}
		defer clear(dh4)
	}
	sk, err = deriveX3DHSecret(dh1, dh2, dh3, dh4, pqSecret)
	if err != nil {
		return nil, nil, err
	}
	ad = associatedData(msg.IdentityKey, bobIK.PublicKey().Bytes())
	return sk, ad, nil
}

func deriveX3DHSecret(dh1, dh2, dh3, dh4, pq []byte) ([]byte, error) {
	ikm := make([]byte, 0, 32+32*4+len(pq))
	for i := 0; i < 32; i++ {
		ikm = append(ikm, 0xff)
	}
	ikm = append(ikm, dh1...)
	ikm = append(ikm, dh2...)
	ikm = append(ikm, dh3...)
	if len(dh4) > 0 {
		ikm = append(ikm, dh4...)
	}
	info := x3dhInfo
	if len(pq) > 0 {
		ikm = append(ikm, pq...)
		info = x3dhPQInfo
	}
	defer clear(ikm)
	salt := make([]byte, sha256.Size)
	return hkdf.Key(sha256.New, ikm, salt, info, 32)
}

func associatedData(ika, ikb []byte) []byte {
	ad := make([]byte, 0, len(ika)+len(ikb))
	ad = append(ad, ika...)
	ad = append(ad, ikb...)
	return ad
}

func checkX25519(raw []byte) error {
	if len(raw) != x25519Size {
		return ErrRefused
	}
	if _, err := ecdh.X25519().NewPublicKey(raw); err != nil {
		return ErrRefused
	}
	return nil
}

func copyPrivate(priv *ecdh.PrivateKey) (*ecdh.PrivateKey, error) {
	if priv == nil {
		return nil, ErrRefused
	}
	copied, err := ecdh.X25519().NewPrivateKey(priv.Bytes())
	if err != nil {
		return nil, ErrRefused
	}
	return copied, nil
}

func clearPrivate(priv *ecdh.PrivateKey) {
	if priv == nil {
		return
	}
	raw := priv.Bytes()
	clear(raw)
}

func keysEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}
