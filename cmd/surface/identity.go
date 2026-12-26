package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/Aryagorjipour/surface/pkg/session"
)

const identitySignInfo = "surface-identity-sign-v1"

func loadSessionIdentity(lookup func(string) (string, bool), myKey string) (*ecdh.PrivateKey, *session.Identity, error) {
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}
	if raw, ok := lookup("SURFACE_IDENTITY_SEED"); ok && strings.TrimSpace(raw) != "" {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
		if err != nil || len(seed) != 32 {
			return nil, nil, errors.New("SURFACE_IDENTITY_SEED")
		}
		priv, err := ecdh.X25519().NewPrivateKey(seed)
		if err != nil {
			return nil, nil, err
		}
		signSeed, err := deriveSignSeed(seed)
		if err != nil {
			return nil, nil, err
		}
		id, err := session.IdentityFromKeys(priv, ed25519.NewKeyFromSeed(signSeed))
		if err != nil {
			return nil, nil, err
		}
		return priv, id, nil
	}
	if myKey == "" || myKey != filepath.Base(myKey) {
		return nil, nil, errors.New("SURFACE_IDENTITY_SEED")
	}
	dir := "surface-identity"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	seed, err := loadOrCreateSeed(filepath.Join(dir, myKey))
	if err != nil {
		return nil, nil, err
	}
	signSeed, err := loadOrCreateSeed(filepath.Join(dir, myKey+".sign"))
	if err != nil {
		return nil, nil, err
	}
	priv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, nil, err
	}
	id, err := session.IdentityFromKeys(priv, ed25519.NewKeyFromSeed(signSeed))
	if err != nil {
		return nil, nil, err
	}
	return priv, id, nil
}

func loadOrCreateSeed(path string) ([]byte, error) {
	seed, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		seed = make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, seed, 0o600); err != nil {
			seed, err = os.ReadFile(path)
			if err != nil {
				return nil, err
			}
		}
	} else if err != nil {
		return nil, err
	}
	if len(seed) != 32 {
		return nil, errors.New("SURFACE_IDENTITY_SEED")
	}
	return seed, nil
}

func deriveSignSeed(dhSeed []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, dhSeed, nil, identitySignInfo, ed25519.SeedSize)
}

func loadDirectRoots(path string) (*x509.CertPool, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, errors.New("SURFACE_DIRECT_CA")
	}
	return pool, nil
}
