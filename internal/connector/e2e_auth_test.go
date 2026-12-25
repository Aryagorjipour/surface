package connector

import (
	"context"
	"crypto/ecdh"
	"fmt"
	"net/http"
	"sync"

	"github.com/Aryagorjipour/surface/internal/session"
)

var e2eSessions sync.Map

func e2eSession(pub string) string {
	if v, ok := e2eSessions.Load(pub); ok {
		if token, _ := v.(string); token != "" {
			return token
		}
	}
	return ""
}

func registerIdentity(ctx context.Context, base string, priv *ecdh.PrivateKey, address, state string) error {
	pub := session.PublicText(priv.PublicKey())
	var chal challengeResponse
	if err := postJSON(ctx, base+"/auth/challenge", map[string]string{"public_key": pub}, http.StatusOK, &chal); err != nil {
		return err
	}
	proof, err := session.ProveChallenge(priv, chal.ServerPublicKey, chal.ChallengeID, chal.Nonce, pub)
	if err != nil {
		return err
	}
	var verified verifyResponse
	if err := postJSON(ctx, base+"/auth/verify", map[string]string{
		"challenge_id": chal.ChallengeID,
		"public_key":   pub,
		"proof":        proof,
	}, http.StatusOK, &verified); err != nil {
		return err
	}
	var registered struct {
		OK bool `json:"ok"`
	}
	if err := postJSON(ctx, base+"/peers", map[string]string{
		"key": pub, "address": address, "state": state, "identity": pub, "session_token": verified.SessionToken,
	}, http.StatusOK, &registered); err != nil {
		return err
	}
	if !registered.OK {
		return fmt.Errorf("not registered")
	}
	e2eSessions.Store(pub, verified.SessionToken)
	return nil
}
