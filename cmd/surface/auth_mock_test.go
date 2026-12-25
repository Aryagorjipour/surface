package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"github.com/Aryagorjipour/surface/internal/session"
)

func encodeMockNonce(nonce []byte) string {
	return base64.RawURLEncoding.EncodeToString(nonce)
}

func replyMockAuth(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/auth/challenge":
		var req struct {
			PublicKey string `json:"public_key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			http.Error(w, "auth error", http.StatusInternalServerError)
			return true
		}
		nonce, err := session.NewChallengeNonce()
		if err != nil {
			http.Error(w, "auth error", http.StatusInternalServerError)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"challenge_id":      "mock-challenge",
			"nonce":             encodeMockNonce(nonce),
			"server_public_key": session.PublicText(priv.PublicKey()),
			"expires_at":        time.Now().Add(time.Minute).UTC(),
		})
		_ = req
		return true
	case r.Method == http.MethodPost && r.URL.Path == "/auth/verify":
		var req struct {
			PublicKey string `json:"public_key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_token": "mock-session",
			"public_key":    req.PublicKey,
			"expires_at":    time.Now().Add(time.Hour).UTC(),
		})
		return true
	default:
		return false
	}
}
