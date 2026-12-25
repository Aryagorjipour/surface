package main

import (
	"github.com/Aryagorjipour/surface/pkg/session"
)

func (a *app) peerKey() string {
	if a == nil || a.identity == nil {
		return ""
	}
	return session.PublicText(a.identity.PublicKey())
}

func (a *app) ensureSession() (string, error) {
	c, err := a.connector()
	if err != nil {
		return "", err
	}
	token, err := c.Session(a.requestCtx())
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	a.sessionToken = token
	a.mu.Unlock()
	return token, nil
}
