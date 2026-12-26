package transportadapters

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/Aryagorjipour/surface/pkg/session"
)

type memICESide struct {
	mu    sync.Mutex
	ufrag string
	pwd   string
	cands []string
}

type memICESignal struct {
	local     *memICESide
	remote    *memICESide
	posts     atomic.Int64
	gets      atomic.Int64
	failPosts atomic.Int64
	failGets  atomic.Int64
}

func (m *memICESignal) PostICE(_ context.Context, ufrag, pwd string, candidates []string) error {
	m.posts.Add(1)
	if m.failPosts.Add(-1) >= 0 {
		return connectorclient.ErrRateLimited
	}
	m.local.mu.Lock()
	m.local.ufrag, m.local.pwd = ufrag, pwd
	m.local.cands = append([]string(nil), candidates...)
	m.local.mu.Unlock()
	return nil
}

func (m *memICESignal) GetICE(_ context.Context) (string, string, []string, error) {
	m.gets.Add(1)
	if m.failGets.Add(-1) >= 0 {
		return "", "", nil, connectorclient.ErrRateLimited
	}
	m.remote.mu.Lock()
	defer m.remote.mu.Unlock()
	return m.remote.ufrag, m.remote.pwd, append([]string(nil), m.remote.cands...), nil
}

func TestEstablishICERetriesRateLimitAndPostsOnChange(t *testing.T) {
	left, right := &memICESide{}, &memICESide{}
	a := &memICESignal{local: left, remote: right}
	b := &memICESignal{local: right, remote: left}
	a.failPosts.Store(2)
	a.failGets.Store(2)
	b.failPosts.Store(1)
	b.failGets.Store(1)

	var key session.HandshakeKey
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	errCh := make(chan error, 2)
	var linkA, linkB interface{ Close() error }
	go func() {
		link, err := EstablishICE(ctx, ICEConfig{IncludeLoopback: true, Controlling: true, HandshakeKey: key}, a)
		if err != nil {
			errCh <- err
			return
		}
		linkA = link
		errCh <- link.Write(ctx, []byte("hello-ice"))
	}()
	go func() {
		link, err := EstablishICE(ctx, ICEConfig{IncludeLoopback: true, Controlling: false, HandshakeKey: key}, b)
		if err != nil {
			errCh <- err
			return
		}
		linkB = link
		got, err := link.Read(ctx)
		if err != nil {
			errCh <- err
			return
		}
		if string(got) != "hello-ice" {
			t.Errorf("got %q", got)
		}
		errCh <- nil
	}()
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	}
	if linkA != nil {
		_ = linkA.Close()
	}
	if linkB != nil {
		_ = linkB.Close()
	}
	if a.posts.Load() < 3 || b.posts.Load() < 2 {
		t.Fatalf("expected retried posts, got a=%d b=%d", a.posts.Load(), b.posts.Load())
	}
	if a.posts.Load() > 12 || b.posts.Load() > 12 {
		t.Fatalf("posted unchanged candidates too often: a=%d b=%d", a.posts.Load(), b.posts.Load())
	}
	if a.gets.Load() > 20 || b.gets.Load() > 20 {
		t.Fatalf("polled too often: a=%d b=%d", a.gets.Load(), b.gets.Load())
	}
}
