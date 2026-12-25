package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/Aryagorjipour/surface/internal/session"
)

type challengeReply struct {
	ChallengeID     string    `json:"challenge_id"`
	Nonce           string    `json:"nonce"`
	ServerPublicKey string    `json:"server_public_key"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type verifyReply struct {
	SessionToken string    `json:"session_token"`
	PublicKey    string    `json:"public_key"`
	ExpiresAt    time.Time `json:"expires_at"`
}

func (a *app) peerKey() string {
	if a == nil || a.identity == nil {
		return ""
	}
	return session.PublicText(a.identity.PublicKey())
}

func (a *app) resolvePeer(ref string) string {
	if session.ValidPublic(ref) {
		return ref
	}
	if a == nil {
		return ref
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.labels != nil {
		if key, ok := a.labels[ref]; ok && key != "" {
			return key
		}
	}
	return ref
}

func (a *app) rememberLabel(label, key string) {
	if a == nil || label == "" || key == "" || label == key {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.labels == nil {
		a.labels = make(map[string]string)
	}
	a.labels[label] = key
}

func (a *app) ensureSession() (string, error) {
	if err := a.ensureIdentity(); err != nil {
		return "", err
	}
	a.mu.Lock()
	token := a.sessionToken
	exp := a.sessionExp
	a.mu.Unlock()
	if token != "" && time.Now().Before(exp.Add(-5*time.Second)) {
		return token, nil
	}
	return a.refreshSession()
}

func (a *app) refreshSession() (string, error) {
	if err := a.ensureIdentity(); err != nil {
		return "", err
	}
	pub := a.peerKey()
	body, err := json.Marshal(map[string]string{"public_key": pub})
	if err != nil {
		return "", err
	}
	resp, err := a.do(http.MethodPost, a.base+"/auth/challenge", body)
	if err != nil {
		return "", err
	}
	defer a.drain(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	var chal challengeReply
	if err := json.NewDecoder(resp.Body).Decode(&chal); err != nil {
		return "", err
	}
	proof, err := session.ProveChallenge(a.identity, chal.ServerPublicKey, chal.ChallengeID, chal.Nonce, pub)
	if err != nil {
		return "", err
	}
	verify := map[string]string{
		"challenge_id": chal.ChallengeID,
		"public_key":   pub,
		"proof":        proof,
	}
	if box := a.mailboxBox(); box != nil {
		mailboxKey, mailboxProof, err := box.ProveMailbox(chal.ServerPublicKey, chal.ChallengeID, chal.Nonce, pub)
		if err != nil {
			return "", err
		}
		verify["mailbox_key"] = mailboxKey
		verify["mailbox_proof"] = mailboxProof
	}
	verifyBody, err := json.Marshal(verify)
	if err != nil {
		return "", err
	}
	resp, err = a.do(http.MethodPost, a.base+"/auth/verify", verifyBody)
	if err != nil {
		return "", err
	}
	defer a.drain(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	var verified verifyReply
	if err := json.NewDecoder(resp.Body).Decode(&verified); err != nil {
		return "", err
	}
	if verified.SessionToken == "" || verified.PublicKey != pub {
		return "", fmt.Errorf("status %d", http.StatusForbidden)
	}
	a.mu.Lock()
	a.sessionToken = verified.SessionToken
	a.sessionExp = verified.ExpiresAt
	a.mu.Unlock()
	return verified.SessionToken, nil
}
