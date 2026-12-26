package session

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
)

const (
	pqPreKeySize     = mlkem.EncapsulationKeySize1024
	pqCiphertextSize = mlkem.CiphertextSize1024
	pqSharedKeySize  = mlkem.SharedKeySize

	// ClassicFallbackWarning is the visible warning when a PQ handshake downgrades.
	ClassicFallbackWarning = "peer has no signed ML-KEM-1024 prekey; handshake downgraded to classic X25519 X3DH"
	// ClassicInboundFallbackWarning is the responder warning when an initial message has no PQ fields.
	ClassicInboundFallbackWarning = "inbound initial message has no ML-KEM-1024 ciphertext; handshake downgraded to classic X25519 X3DH"
)

// RotatePQPreKey generates a new signed ML-KEM-1024 prekey and keeps the previous private key.
func (s *PreKeyStore) RotatePQPreKey() (uint32, error) {
	if s == nil {
		return 0, ErrRefused
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextPQ
	s.nextPQ++
	s.pqSigned[id] = dk
	s.currentPQ = id
	return id, nil
}

// InitiatePQXDH verifies bobBundle and starts hybrid X25519 + ML-KEM-1024 PQXDH.
// A classic-only bundle is rejected with [ErrPQRequired] unless opts.AllowClassicFallback is set.
func InitiatePQXDH(alice *Identity, bobBundle PreKeyBundle, opts X3DHOptions) (*X3DHInitialMessage, *Ratchet, X3DHNegotiation, error) {
	if alice == nil || alice.priv == nil {
		return nil, nil, X3DHNegotiation{}, ErrRefused
	}
	if err := VerifyPreKeyBundle(bobBundle); err != nil {
		return nil, nil, X3DHNegotiation{}, err
	}
	if !bobBundle.HasPQPreKey() {
		if !opts.AllowClassicFallback {
			return nil, nil, X3DHNegotiation{}, ErrPQRequired
		}
		msg, ratchet, err := InitiateX3DH(alice, bobBundle, opts)
		if err != nil {
			return nil, nil, X3DHNegotiation{}, err
		}
		return msg, ratchet, classicFallbackNegotiation(), nil
	}
	msg, ratchet, err := initiateHybrid(alice, bobBundle, opts)
	if err != nil {
		return nil, nil, X3DHNegotiation{}, err
	}
	return msg, ratchet, X3DHNegotiation{UsedPQ: true}, nil
}

// RespondPQXDH recomputes a hybrid PQXDH secret, or classic X3DH when the initial
// message has no PQ ciphertext and opts.AllowClassicFallback is set.
// A failed handshake leaves Bob's one-time prekey unused.
func RespondPQXDH(store *PreKeyStore, msg *X3DHInitialMessage, opts X3DHOptions) ([]byte, *Ratchet, X3DHNegotiation, error) {
	if store == nil || msg == nil {
		return nil, nil, X3DHNegotiation{}, ErrRefused
	}
	if !hasPQInitial(msg) {
		if !opts.AllowClassicFallback {
			return nil, nil, X3DHNegotiation{}, ErrPQRequired
		}
		plain, ratchet, err := RespondX3DH(store, msg, opts)
		if err != nil {
			return nil, nil, X3DHNegotiation{}, err
		}
		return plain, ratchet, classicInboundFallbackNegotiation(), nil
	}
	plain, ratchet, err := respondHybrid(store, msg, opts)
	if err != nil {
		return nil, nil, X3DHNegotiation{}, err
	}
	return plain, ratchet, X3DHNegotiation{UsedPQ: true}, nil
}

func classicFallbackNegotiation() X3DHNegotiation {
	return X3DHNegotiation{
		DowngradedToClassic: true,
		Warning:             ClassicFallbackWarning,
	}
}

func classicInboundFallbackNegotiation() X3DHNegotiation {
	return X3DHNegotiation{
		DowngradedToClassic: true,
		Warning:             ClassicInboundFallbackWarning,
	}
}

// HasPQPreKey reports whether the store currently holds a signed ML-KEM-1024 prekey.
func (s *PreKeyStore) HasPQPreKey() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentPQ != 0 && s.pqSigned[s.currentPQ] != nil
}

// PQDecapsulationKeys returns copies of held ML-KEM-1024 private prekeys, current first.
func (s *PreKeyStore) PQDecapsulationKeys() []*mlkem.DecapsulationKey1024 {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*mlkem.DecapsulationKey1024, 0, len(s.pqSigned))
	if dk := clonePQKey(s.pqSigned[s.currentPQ]); dk != nil {
		out = append(out, dk)
	}
	for id, dk := range s.pqSigned {
		if id == s.currentPQ {
			continue
		}
		if cloned := clonePQKey(dk); cloned != nil {
			out = append(out, cloned)
		}
	}
	return out
}

func clonePQKey(dk *mlkem.DecapsulationKey1024) *mlkem.DecapsulationKey1024 {
	if dk == nil {
		return nil
	}
	raw := dk.Bytes()
	cloned, err := mlkem.NewDecapsulationKey1024(raw)
	clear(raw)
	if err != nil {
		return nil
	}
	return cloned
}

func hasPQInitial(msg *X3DHInitialMessage) bool {
	return msg != nil && msg.PQPreKeyID != 0 && len(msg.PQCiphertext) == pqCiphertextSize
}

func initiateHybrid(alice *Identity, bobBundle PreKeyBundle, opts X3DHOptions) (*X3DHInitialMessage, *Ratchet, error) {
	ek, err := mlkem.NewEncapsulationKey1024(bobBundle.PQPreKey)
	if err != nil {
		return nil, nil, ErrInvalidPQPreKey
	}
	pqSecret, pqCiphertext := ek.Encapsulate()
	defer clear(pqSecret)
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sk, ad, err := pqxdhAlice(alice.priv, eph, bobBundle, pqSecret, pqCiphertext)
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
		PQPreKeyID:     bobBundle.PQPreKeyID,
		PQCiphertext:   append([]byte(nil), pqCiphertext...),
	}
	if bobBundle.HasOneTimePreKey() {
		msg.HasOneTimePreKey = true
		msg.OneTimePreKeyID = bobBundle.OneTimePreKeyID
	}
	return msg, ratchet, nil
}

func respondHybrid(store *PreKeyStore, msg *X3DHInitialMessage, opts X3DHOptions) ([]byte, *Ratchet, error) {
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
	if msg.PQPreKeyID == 0 || len(msg.PQCiphertext) != pqCiphertextSize {
		return nil, nil, ErrInvalidPQPreKey
	}
	spk := store.signed[msg.SignedPreKeyID]
	if spk == nil {
		return nil, nil, ErrUnknownPreKey
	}
	dk := store.pqSigned[msg.PQPreKeyID]
	if dk == nil {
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
	pqSecret, err := dk.Decapsulate(msg.PQCiphertext)
	if err != nil {
		return nil, nil, ErrInvalidPQPreKey
	}
	defer clear(pqSecret)
	sk, ad, err := pqxdhBob(store.identity.priv, spk, opk, msg, pqSecret)
	if err != nil {
		return nil, nil, err
	}
	defer clear(sk)
	ratchet, err := InitBobRatchet(sk, spk, ad, RatchetConfig{
		MaxSkip:          opts.MaxSkip,
		MaxStoredSkipped: opts.MaxStoredSkipped,
	})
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

func attachPQPreKeyLocked(s *PreKeyStore, bundle *PreKeyBundle) error {
	if s.currentPQ == 0 {
		return nil
	}
	dk := s.pqSigned[s.currentPQ]
	if dk == nil {
		return ErrUnknownPreKey
	}
	bundle.PQPreKeyID = s.currentPQ
	bundle.PQPreKey = append([]byte(nil), dk.EncapsulationKey().Bytes()...)
	sig, err := signPQPreKey(s.identity, bundle.PQPreKeyID, bundle.PQPreKey)
	if err != nil {
		return err
	}
	bundle.PQPreKeySig = sig
	return nil
}

func verifyPQPreKey(bundle PreKeyBundle) error {
	if bundle.PQPreKeyID == 0 && len(bundle.PQPreKey) == 0 && len(bundle.PQPreKeySig) == 0 {
		return nil
	}
	if bundle.PQPreKeyID == 0 || len(bundle.PQPreKey) != pqPreKeySize {
		return ErrInvalidPQPreKey
	}
	if _, err := mlkem.NewEncapsulationKey1024(bundle.PQPreKey); err != nil {
		return ErrInvalidPQPreKey
	}
	if len(bundle.PQPreKeySig) != ed25519SigSize {
		return ErrInvalidPQPreKeySignature
	}
	payload := signedPQPreKeyPayload(bundle.IdentityKey, bundle.IdentitySignKey, bundle.PQPreKeyID, bundle.PQPreKey)
	if !ed25519.Verify(ed25519.PublicKey(bundle.IdentitySignKey), payload, bundle.PQPreKeySig) {
		return ErrInvalidPQPreKeySignature
	}
	return nil
}

func signPQPreKey(id *Identity, pqID uint32, pqPreKey []byte) ([]byte, error) {
	if id == nil || len(id.sign) != ed25519.PrivateKeySize {
		return nil, ErrRefused
	}
	payload := signedPQPreKeyPayload(id.PublicKey(), id.SignPublicKey(), pqID, pqPreKey)
	return ed25519.Sign(id.sign, payload), nil
}

func signedPQPreKeyPayload(identityKey, signKey []byte, pqID uint32, pqPreKey []byte) []byte {
	out := make([]byte, 0, len(pqPKLabel)+x25519Size+ed25519PubSize+4+len(pqPreKey))
	out = append(out, pqPKLabel...)
	out = append(out, identityKey...)
	out = append(out, signKey...)
	var id [4]byte
	binary.BigEndian.PutUint32(id[:], pqID)
	out = append(out, id[:]...)
	out = append(out, pqPreKey...)
	return out
}

func pqxdhAlice(aliceIK, eph *ecdh.PrivateKey, bundle PreKeyBundle, pqSecret, pqCiphertext []byte) (sk, ad []byte, err error) {
	dh1, dh2, dh3, dh4, err := x3dhSharedSecretsAlice(aliceIK, eph, bundle)
	if err != nil {
		return nil, nil, err
	}
	defer clear(dh1)
	defer clear(dh2)
	defer clear(dh3)
	defer clear(dh4)
	sk, err = derivePQXDHSecret(dh1, dh2, dh3, dh4, pqSecret)
	if err != nil {
		return nil, nil, err
	}
	ad = pqAssociatedData(aliceIK.PublicKey().Bytes(), bundle.IdentityKey, bundle.PQPreKeyID, pqCiphertext)
	return sk, ad, nil
}

func pqxdhBob(bobIK, spk, opk *ecdh.PrivateKey, msg *X3DHInitialMessage, pqSecret []byte) (sk, ad []byte, err error) {
	dh1, dh2, dh3, dh4, err := x3dhSharedSecretsBob(bobIK, spk, opk, msg)
	if err != nil {
		return nil, nil, err
	}
	defer clear(dh1)
	defer clear(dh2)
	defer clear(dh3)
	defer clear(dh4)
	sk, err = derivePQXDHSecret(dh1, dh2, dh3, dh4, pqSecret)
	if err != nil {
		return nil, nil, err
	}
	ad = pqAssociatedData(msg.IdentityKey, bobIK.PublicKey().Bytes(), msg.PQPreKeyID, msg.PQCiphertext)
	return sk, ad, nil
}

func x3dhSharedSecretsAlice(aliceIK, eph *ecdh.PrivateKey, bundle PreKeyBundle) (dh1, dh2, dh3, dh4 []byte, err error) {
	spk, err := ecdh.X25519().NewPublicKey(bundle.SignedPreKey)
	if err != nil {
		return nil, nil, nil, nil, ErrRefused
	}
	bobIK, err := ecdh.X25519().NewPublicKey(bundle.IdentityKey)
	if err != nil {
		return nil, nil, nil, nil, ErrRefused
	}
	dh1, err = aliceIK.ECDH(spk)
	if err != nil {
		return nil, nil, nil, nil, ErrRefused
	}
	dh2, err = eph.ECDH(bobIK)
	if err != nil {
		clear(dh1)
		return nil, nil, nil, nil, ErrRefused
	}
	dh3, err = eph.ECDH(spk)
	if err != nil {
		clear(dh1)
		clear(dh2)
		return nil, nil, nil, nil, ErrRefused
	}
	if bundle.HasOneTimePreKey() {
		opk, err := ecdh.X25519().NewPublicKey(bundle.OneTimePreKey)
		if err != nil {
			clear(dh1)
			clear(dh2)
			clear(dh3)
			return nil, nil, nil, nil, ErrRefused
		}
		dh4, err = eph.ECDH(opk)
		if err != nil {
			clear(dh1)
			clear(dh2)
			clear(dh3)
			return nil, nil, nil, nil, ErrRefused
		}
	}
	return dh1, dh2, dh3, dh4, nil
}

func x3dhSharedSecretsBob(bobIK, spk, opk *ecdh.PrivateKey, msg *X3DHInitialMessage) (dh1, dh2, dh3, dh4 []byte, err error) {
	aliceIK, err := ecdh.X25519().NewPublicKey(msg.IdentityKey)
	if err != nil {
		return nil, nil, nil, nil, ErrRefused
	}
	eph, err := ecdh.X25519().NewPublicKey(msg.EphemeralKey)
	if err != nil {
		return nil, nil, nil, nil, ErrRefused
	}
	dh1, err = spk.ECDH(aliceIK)
	if err != nil {
		return nil, nil, nil, nil, ErrRefused
	}
	dh2, err = bobIK.ECDH(eph)
	if err != nil {
		clear(dh1)
		return nil, nil, nil, nil, ErrRefused
	}
	dh3, err = spk.ECDH(eph)
	if err != nil {
		clear(dh1)
		clear(dh2)
		return nil, nil, nil, nil, ErrRefused
	}
	if msg.HasOneTimePreKey {
		if opk == nil {
			clear(dh1)
			clear(dh2)
			clear(dh3)
			return nil, nil, nil, nil, ErrUnknownPreKey
		}
		dh4, err = opk.ECDH(eph)
		if err != nil {
			clear(dh1)
			clear(dh2)
			clear(dh3)
			return nil, nil, nil, nil, ErrRefused
		}
	}
	return dh1, dh2, dh3, dh4, nil
}

func derivePQXDHSecret(dh1, dh2, dh3, dh4, pq []byte) ([]byte, error) {
	if len(pq) != pqSharedKeySize {
		return nil, ErrRefused
	}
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
	ikm = append(ikm, pq...)
	defer clear(ikm)
	salt := make([]byte, sha256.Size)
	return hkdf.Key(sha256.New, ikm, salt, pqxdhInfo, 32)
}

func pqAssociatedData(ika, ikb []byte, pqID uint32, pqCiphertext []byte) []byte {
	ad := associatedData(ika, ikb)
	var id [4]byte
	binary.BigEndian.PutUint32(id[:], pqID)
	ad = append(ad, id[:]...)
	ad = append(ad, pqCiphertext...)
	return ad
}
