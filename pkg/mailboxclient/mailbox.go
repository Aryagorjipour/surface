// Package mailboxclient is the client-side offline mailbox.
//
// A [Box] seals one short line for a held recipient key, stages the
// ciphertext, and later opens drops collected for this identity.
// The connector shelf stores ciphertext only.
//
// Peer identifiers on the connector are unpadded base64url X25519 identity
// public keys. A mailbox recipient key is a separate X25519 public key in
// [RecipientKey] text form.
//
// This is a pre-release internal API. It is not yet tagged or released as a
// public module.
package mailboxclient

import (
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"
)

const (
	versionByte  = 2
	idLen        = 16
	fpLen        = 32
	pubLen       = 32
	nonceLen     = 12
	tagLen       = 16
	headerLen    = 1 + fpLen + pubLen + nonceLen
	maxNameRunes = 128
	maxNameBytes = 512
	// MaxPlain is the longest line in bytes after UTF-8 validation.
	// 16 KiB holds a hybrid PQXDH v2 envelope and a hybrid HPKE mailbox blob.
	MaxPlain = 16 << 10
	// MaxBytes is the longest sealed blob, including header and tag.
	MaxBytes = headerLen + 2 + maxNameBytes + MaxPlain + tagLen
	// MinBytes is the shortest sealed blob the shelf accepts.
	MinBytes  = headerLen
	keyPrefix = "x25519:"
	sealInfo  = "surface-mailbox-v2"
)

var (
	// ErrOff is returned when the mailbox TTL is not positive.
	ErrOff = errors.New("mailbox off")
	// ErrNoKey is returned when Leave has no held recipient key for the peer.
	ErrNoKey = errors.New("recipient key not held")
	// ErrBusy is returned when a live conversation already owns the peer.
	ErrBusy = errors.New("conversation owns peer")
	// ErrHeld is returned when Hold would replace a name or key already in the book.
	ErrHeld = errors.New("held key differs")
	// ErrTooBig is returned when a line or blob exceeds the mailbox size limits.
	ErrTooBig = errors.New("line too long")
	// ErrInvalid is returned when a name, key, id, slot, or blob is malformed.
	ErrInvalid = errors.New("invalid drop")
	// ErrConflict is returned when a drop id is already stored with different bytes.
	ErrConflict = errors.New("drop id already stored")
	// ErrUnauth is returned when a blob cannot be opened with the held sender key.
	ErrUnauth = errors.New("drop unreadable")
	// ErrNotFound is returned when a mailbox HTTP call finds no matching drop.
	ErrNotFound = errors.New("drop not found")
	// ErrUnauthorized is returned when a mailbox HTTP call lacks a valid session.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrForbidden is returned when a mailbox HTTP call is refused for this identity.
	ErrForbidden = errors.New("forbidden")
	// ErrRateLimited is returned when a mailbox HTTP call is refused by a rate limit.
	ErrRateLimited = errors.New("too many requests")
	// ErrUnavailable is returned when a mailbox HTTP call fails for any other reason.
	ErrUnavailable = errors.New("mailbox unavailable")
)

// Class is the log word for err.
// The word is not a peer name and not a payload.
func Class(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrOff):
		return "off"
	case errors.Is(err, ErrNoKey):
		return "no-key"
	case errors.Is(err, ErrBusy):
		return "busy"
	case errors.Is(err, ErrHeld):
		return "differs"
	case errors.Is(err, ErrTooBig):
		return "too-big"
	case errors.Is(err, ErrInvalid):
		return "invalid"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrUnauth):
		return "unauth"
	case errors.Is(err, ErrNotFound):
		return "not-found"
	case errors.Is(err, ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, ErrForbidden):
		return "forbidden"
	case errors.Is(err, ErrRateLimited):
		return "too-many"
	default:
		return "unavailable"
	}
}

// PeerName is a local display name for a held mailbox recipient.
// It is not a connector peer identifier.
type PeerName struct{ s string }

// ParsePeer refuses an empty name or a name over 128 runes.
func ParsePeer(s string) (PeerName, error) {
	if s == "" || utf8.RuneCountInString(s) > maxNameRunes || len(s) > maxNameBytes {
		return PeerName{}, ErrInvalid
	}
	return PeerName{s: s}, nil
}

// String returns the local display name.
func (n PeerName) String() string { return n.s }

// RecipientKey is an X25519 public key the sender already holds.
// The text form is x25519: and standard base64, so an admission proof does not parse.
type RecipientKey struct {
	pub *ecdh.PublicKey
}

// ParseRecipientKey decodes a mailbox recipient key in x25519: text form.
func ParseRecipientKey(text string) (RecipientKey, error) {
	rest, ok := strings.CutPrefix(text, keyPrefix)
	if !ok || rest == "" {
		return RecipientKey{}, ErrInvalid
	}
	raw, err := base64.StdEncoding.DecodeString(rest)
	if err != nil || len(raw) != pubLen {
		return RecipientKey{}, ErrInvalid
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return RecipientKey{}, ErrInvalid
	}
	return RecipientKey{pub: pub}, nil
}

// String returns the x25519: text form, or empty when the key is unset.
func (k RecipientKey) String() string {
	if k.pub == nil {
		return ""
	}
	return keyPrefix + base64.StdEncoding.EncodeToString(k.pub.Bytes())
}

// PublicKey returns the X25519 public key, or nil.
func (k RecipientKey) PublicKey() *ecdh.PublicKey {
	return k.pub
}

// PrivateKey returns this mailbox identity's X25519 private key, or nil.
func (id Identity) PrivateKey() *ecdh.PrivateKey {
	return id.priv
}

func (k RecipientKey) equal(o RecipientKey) bool {
	if k.pub == nil || o.pub == nil {
		return false
	}
	a := k.pub.Bytes()
	b := o.pub.Bytes()
	return subtle.ConstantTimeCompare(a, b) == 1
}

// Held is one local book entry: a display name bound to a recipient key.
type Held struct {
	name PeerName
	key  RecipientKey
}

// Line is one UTF-8 mailbox message within MaxPlain.
type Line struct{ text string }

// ParseLine refuses empty, invalid UTF-8, or oversize text.
func ParseLine(s string) (Line, error) {
	if !utf8.ValidString(s) {
		return Line{}, ErrInvalid
	}
	if len(s) > MaxPlain {
		return Line{}, ErrTooBig
	}
	if s == "" {
		return Line{}, ErrInvalid
	}
	return Line{text: s}, nil
}

// String returns the line text.
func (l Line) String() string { return l.text }

// DropID is the owner of one staged line.
// Sixteen random bytes, 32 hex characters on the wire.
type DropID struct{ b [idLen]byte }

// NewDropID returns a random drop id.
func NewDropID() (DropID, error) {
	var id DropID
	if _, err := randRead(id.b[:]); err != nil {
		return DropID{}, err
	}
	return id, nil
}

// ParseDropID decodes a 32-character hex drop id.
func ParseDropID(text string) (DropID, error) {
	if len(text) != idLen*2 {
		return DropID{}, ErrInvalid
	}
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != idLen {
		return DropID{}, ErrInvalid
	}
	var id DropID
	copy(id.b[:], raw)
	return id, nil
}

// String returns the 32-character hex form.
func (id DropID) String() string { return hex.EncodeToString(id.b[:]) }

// Slot is SHA-256 of the recipient public key bytes.
type Slot struct{ b [fpLen]byte }

// SlotOf returns the shelf slot for k.
func SlotOf(k RecipientKey) Slot {
	if k.pub == nil {
		return Slot{}
	}
	return Slot{b: sha256.Sum256(k.pub.Bytes())}
}

// String returns the 64-character hex form.
func (s Slot) String() string { return hex.EncodeToString(s.b[:]) }

// ParseSlot decodes a 64-character hex slot.
func ParseSlot(text string) (Slot, error) {
	if len(text) != fpLen*2 {
		return Slot{}, ErrInvalid
	}
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != fpLen {
		return Slot{}, ErrInvalid
	}
	var slot Slot
	copy(slot.b[:], raw)
	return slot, nil
}

// Ciphertext is one sealed mailbox blob.
type Ciphertext struct{ raw []byte }

// Bytes returns a copy of the sealed blob.
func (c Ciphertext) Bytes() []byte {
	return append([]byte(nil), c.raw...)
}

// RawCiphertext wraps raw blob bytes without validating them.
// The shelf checks MinBytes and MaxBytes on Stage.
func RawCiphertext(raw []byte) Ciphertext {
	return Ciphertext{raw: append([]byte(nil), raw...)}
}

// Identity is one mailbox X25519 key pair.
type Identity struct {
	priv *ecdh.PrivateKey
}

// Public returns the mailbox recipient key for id.
func (id Identity) Public() RecipientKey {
	if id.priv == nil {
		return RecipientKey{}
	}
	return RecipientKey{pub: id.priv.PublicKey()}
}

// Delivered is one opened drop.
type Delivered struct {
	// ID is the drop id.
	ID DropID
	// From is the sender display name sealed in the blob.
	From PeerName
	// Text is the opened line.
	Text string
}

// Stored is one shelf row: a drop id and its ciphertext.
type Stored struct {
	// ID is the drop id.
	ID DropID
	// Body is the sealed blob.
	Body Ciphertext
}
