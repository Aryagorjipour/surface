package main

import (
	"context"
	"errors"
	"strings"

	"github.com/Aryagorjipour/surface/internal/transportadapters"
	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/Aryagorjipour/surface/pkg/conv"
	"github.com/Aryagorjipour/surface/pkg/transport"
	"github.com/pion/ice/v4"
)

type iceDialer struct {
	app *app
}

func (d *iceDialer) Establish(ctx context.Context, req conv.ICEConnect) (transport.Transport, error) {
	if d == nil || d.app == nil || req.RequestID == "" {
		return nil, errors.New("refused")
	}
	client, err := d.app.connector()
	if err != nil {
		return nil, err
	}
	cfg := transportadapters.ICEConfig{
		IncludeLoopback: true,
		Controlling:     req.Controlling,
		HandshakeKey:    req.Key,
		URLs:            d.app.iceURLs(),
	}
	if user, pass, urls, ok := d.app.turnCredentials(ctx, client); ok {
		cfg.Username = user
		cfg.Password = pass
		cfg.URLs = append(cfg.URLs, urls...)
	} else {
		cfg.URLs = stunOnly(cfg.URLs)
	}
	if d.app.relayOnly {
		cfg.RelayOnly = true
		cfg.CandidateTypes = []ice.CandidateType{ice.CandidateTypeRelay}
	}
	return transportadapters.EstablishICE(ctx, cfg, iceSignaler{client: client, id: req.RequestID})
}

type iceSignaler struct {
	client *connectorclient.Client
	id     string
}

func (s iceSignaler) PostICE(ctx context.Context, ufrag, pwd string, candidates []string) error {
	return s.client.PostICESignal(ctx, s.id, connectorclient.ICESignal{
		Ufrag:      ufrag,
		Pwd:        pwd,
		Candidates: candidates,
	})
}

func (s iceSignaler) GetICE(ctx context.Context) (string, string, []string, error) {
	got, err := s.client.GetICESignal(ctx, s.id)
	if err != nil {
		return "", "", nil, err
	}
	return got.Ufrag, got.Pwd, got.Candidates, nil
}

func (a *app) iceURLs() []string {
	if a == nil {
		return nil
	}
	var out []string
	for _, raw := range []string{a.stunURL, a.relayAddr} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		out = append(out, normalizeICEURL(raw)...)
	}
	return out
}

func stunOnly(urls []string) []string {
	var out []string
	for _, raw := range urls {
		if strings.HasPrefix(raw, "stun:") || strings.HasPrefix(raw, "stuns:") {
			out = append(out, raw)
		}
	}
	return out
}

func normalizeICEURL(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if strings.Contains(raw, ":") && (strings.HasPrefix(raw, "stun:") || strings.HasPrefix(raw, "stuns:") || strings.HasPrefix(raw, "turn:") || strings.HasPrefix(raw, "turns:") || strings.HasPrefix(raw, "stun://") || strings.HasPrefix(raw, "turn://")) {
		return []string{raw}
	}
	return []string{"turn:" + raw}
}

func (a *app) turnCredentials(ctx context.Context, client *connectorclient.Client) (string, string, []string, bool) {
	if a != nil && strings.TrimSpace(a.relayUser) != "" && strings.TrimSpace(a.relayPass) != "" {
		urls := []string{}
		if relay := strings.TrimSpace(a.relayAddr); relay != "" {
			urls = normalizeICEURL(relay)
		}
		return a.relayUser, a.relayPass, urls, true
	}
	if client == nil {
		return "", "", nil, false
	}
	creds, err := client.RelayCredentials(ctx)
	if err != nil {
		if errors.Is(err, connectorclient.ErrRelayNotEntitled) || errors.Is(err, connectorclient.ErrRelayNotConfigured) {
			return "", "", nil, false
		}
		return "", "", nil, false
	}
	if creds == nil || creds.Username == "" || creds.Password == "" {
		return "", "", nil, false
	}
	return creds.Username, creds.Password, append([]string(nil), creds.URLs...), true
}
