package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/Aryagorjipour/surface/pkg/connectorclient"
)

func (a *app) requestCtx() context.Context {
	if a != nil && a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

func (a *app) connector() (*connectorclient.Client, error) {
	if a == nil {
		return nil, connectorclient.ErrInvalid
	}
	if err := a.ensureIdentity(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	if a.client != nil && a.clientBase == a.base {
		c := a.client
		a.mu.Unlock()
		return c, nil
	}
	a.mu.Unlock()
	c, err := connectorclient.New(connectorclient.Config{
		BaseURL:   a.base,
		Identity:  a.identity,
		JoinToken: a.token,
	})
	if err != nil {
		return nil, err
	}
	if box := a.mailboxBox(); box != nil {
		c.SetMailbox(box)
	}
	a.mu.Lock()
	a.client = c
	a.clientBase = a.base
	a.mu.Unlock()
	return c, nil
}

func mapClientErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, connectorclient.ErrRateLimited) {
		return errors.New("too many requests")
	}
	if errors.Is(err, connectorclient.ErrNotFound) {
		return fmt.Errorf("not found")
	}
	if errors.Is(err, connectorclient.ErrFederationDisabled) {
		return connectorclient.ErrFederationDisabled
	}
	if errors.Is(err, connectorclient.ErrFederationVersion) {
		return connectorclient.ErrFederationVersion
	}
	if errors.Is(err, connectorclient.ErrIdentityMismatch) {
		return connectorclient.ErrIdentityMismatch
	}
	return err
}

func peerFromClient(p *connectorclient.Peer) *peer {
	if p == nil {
		return nil
	}
	return &peer{Key: p.Key, Address: p.Address, State: p.State, Identity: p.Identity}
}
