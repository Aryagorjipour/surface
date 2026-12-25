package connector

import (
	"context"
	"time"
)

// Presence is the peer directory used by Handlers.
// *Store implements Presence. Tests may supply an in-memory fake.
type Presence interface {
	SetNow(now func() time.Time)
	SetSilenceWindow(window time.Duration)
	UpsertPeerMailbox(ctx context.Context, key, address, state, identity, mailboxKey string) error
	GetPeer(ctx context.Context, key string) (address, state, identity string, lastSeen time.Time, err error)
	CountLivePeers(ctx context.Context, now time.Time, window time.Duration) (int, error)
	Prune(ctx context.Context, now time.Time, window time.Duration) ([]string, error)
}

// RequestLog is the optional shared request store and peer cache.
// *RedisCache implements RequestLog. A nil RequestLog disables Redis.
type RequestLog interface {
	SetRequest(ctx context.Context, cr *ConnectRequest, ttl time.Duration) error
	DelRequest(ctx context.Context, id, toKey string) error
	PendingIDs(ctx context.Context, toKey string) ([]string, error)
	Load(ctx context.Context) ([]storedRequest, int, error)
	GetPeer(ctx context.Context, key string) (*cachedPeer, error)
	SetPeer(ctx context.Context, key string, p peerResponse, lastSeen int64, ttl time.Duration) error
	DelPeer(ctx context.Context, key string) error
}

func livePresence(p Presence) Presence {
	if p == nil {
		return nil
	}
	if s, ok := p.(*Store); ok && s == nil {
		return nil
	}
	return p
}

func liveRequests(r RequestLog) RequestLog {
	if r == nil {
		return nil
	}
	if c, ok := r.(*RedisCache); ok && c == nil {
		return nil
	}
	return r
}

var (
	_ Presence   = (*Store)(nil)
	_ RequestLog = (*RedisCache)(nil)
)
