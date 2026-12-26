package relay

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // TURN REST (coturn) passwords are HMAC-SHA1.
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/pion/turn/v5"
)

const defaultCredentialTTL = 10 * time.Minute

var (
	// ErrInvalidCredential is returned when a TURN REST username or password is malformed.
	ErrInvalidCredential = errors.New("invalid relay credential")
	// ErrExpiredCredential is returned when a TURN REST username is past its expiry.
	ErrExpiredCredential = errors.New("expired relay credential")
	// ErrForgedCredential is returned when the HMAC password does not match.
	ErrForgedCredential = errors.New("forged relay credential")
)

// Credentials is one issued TURN REST username and password.
type Credentials struct {
	Username  string
	Password  string
	ExpiresAt time.Time
	TTL       time.Duration
}

// IssueCredentials returns TURN REST credentials bound to pubkey.
// username is "<unix_expiry>:<pubkey>" and password is
// base64(HMAC-SHA1(secret, username)).
func IssueCredentials(secret, pubkey string, ttl time.Duration, now time.Time) (Credentials, error) {
	if secret == "" || !session.ValidPublic(pubkey) {
		return Credentials{}, ErrInvalidCredential
	}
	if ttl <= 0 {
		ttl = defaultCredentialTTL
	}
	if now.IsZero() {
		now = time.Now()
	}
	exp := now.Add(ttl)
	username := strconv.FormatInt(exp.Unix(), 10) + ":" + pubkey
	password := restPassword(secret, username)
	return Credentials{
		Username:  username,
		Password:  password,
		ExpiresAt: exp,
		TTL:       ttl,
	}, nil
}

// ParseUsername splits a TURN REST username into expiry and identity public key.
func ParseUsername(username string) (expiry time.Time, pubkey string, err error) {
	expText, pub, ok := strings.Cut(username, ":")
	if !ok || expText == "" || pub == "" || strings.Contains(pub, ":") {
		return time.Time{}, "", ErrInvalidCredential
	}
	unix, err := strconv.ParseInt(expText, 10, 64)
	if err != nil || unix <= 0 {
		return time.Time{}, "", ErrInvalidCredential
	}
	if !session.ValidPublic(pub) {
		return time.Time{}, "", ErrInvalidCredential
	}
	return time.Unix(unix, 0), pub, nil
}

// VerifyCredentials checks expiry, pubkey format, and the HMAC password.
// The password compare is constant time.
func VerifyCredentials(secret, username, password string, now time.Time) (string, time.Time, error) {
	if secret == "" {
		return "", time.Time{}, ErrInvalidCredential
	}
	exp, pub, err := ParseUsername(username)
	if err != nil {
		return "", time.Time{}, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	if !now.Before(exp) {
		return "", time.Time{}, ErrExpiredCredential
	}
	want := restPassword(secret, username)
	if !hmac.Equal([]byte(want), []byte(password)) {
		return "", time.Time{}, ErrForgedCredential
	}
	return pub, exp, nil
}

// VerifyUsername checks expiry and pubkey format for a TURN username.
// The HMAC password is enforced by the TURN MESSAGE-INTEGRITY check
// against the key derived from this username.
func VerifyUsername(secret, username string, now time.Time) (string, time.Time, error) {
	if secret == "" {
		return "", time.Time{}, ErrInvalidCredential
	}
	exp, pub, err := ParseUsername(username)
	if err != nil {
		return "", time.Time{}, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	if !now.Before(exp) {
		return "", time.Time{}, ErrExpiredCredential
	}
	return pub, exp, nil
}

func restPassword(secret, username string) string {
	mac := hmac.New(sha1.New, []byte(secret))
	_, _ = mac.Write([]byte(username))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func authKey(username, realm, secret string) []byte {
	return turn.GenerateAuthKey(username, realm, restPassword(secret, username))
}
