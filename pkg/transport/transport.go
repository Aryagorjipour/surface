// Package transport defines a WebSocket-free frame carrier.
//
// [Transport] moves opaque frames. [Pipe] returns two connected in-memory
// ends for tests and local peers.
//
// This is a pre-release internal API. It is not yet tagged or released as a
// public module.
package transport

import (
	"context"
	"errors"
	"sync"
)

// ErrClosed is returned by [Transport.Read] and [Transport.Write] after this
// end or the peer has closed and no unread frames remain.
var ErrClosed = errors.New("transport closed")

// Transport is a bidirectional frame carrier. Read returns the next frame.
// Write sends one frame. Close unblocks pending Read and Write calls.
type Transport interface {
	Read(ctx context.Context) ([]byte, error)
	Write(ctx context.Context, frame []byte) error
	Close() error
}

const pipeBuffer = 16

// Pipe returns two connected in-memory transports. A frame written to one
// end is read from the other. Close on either end unblocks the peer.
func Pipe() (Transport, Transport) {
	ab := make(chan []byte, pipeBuffer)
	ba := make(chan []byte, pipeBuffer)
	aClosed := make(chan struct{})
	bClosed := make(chan struct{})
	a := &pipe{in: ba, out: ab, local: aClosed, remote: bClosed}
	b := &pipe{in: ab, out: ba, local: bClosed, remote: aClosed}
	return a, b
}

type pipe struct {
	in     <-chan []byte
	out    chan<- []byte
	local  chan struct{}
	remote chan struct{}
	once   sync.Once
}

func (p *pipe) Read(ctx context.Context) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := p.localClosed(); err != nil {
		return nil, err
	}
	if frame, ok := recv(p.in); ok {
		return clone(frame), nil
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.local:
		return nil, ErrClosed
	case frame := <-p.in:
		return clone(frame), nil
	case <-p.remote:
		if err := p.localClosed(); err != nil {
			return nil, err
		}
		if frame, ok := recv(p.in); ok {
			return clone(frame), nil
		}
		return nil, ErrClosed
	}
}

func (p *pipe) Write(ctx context.Context, frame []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := p.unavailable(); err != nil {
		return err
	}
	payload := clone(frame)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.local:
		return ErrClosed
	case <-p.remote:
		return ErrClosed
	case p.out <- payload:
		return nil
	}
}

// Close marks this end closed and unblocks the peer. A second Close returns nil.
func (p *pipe) Close() error {
	p.once.Do(func() {
		close(p.local)
	})
	return nil
}

func (p *pipe) localClosed() error {
	select {
	case <-p.local:
		return ErrClosed
	default:
		return nil
	}
}

func (p *pipe) unavailable() error {
	if err := p.localClosed(); err != nil {
		return err
	}
	select {
	case <-p.remote:
		return ErrClosed
	default:
		return nil
	}
}

func recv(in <-chan []byte) ([]byte, bool) {
	select {
	case frame := <-in:
		return frame, true
	default:
		return nil, false
	}
}

func clone(frame []byte) []byte {
	if frame == nil {
		return []byte{}
	}
	return append([]byte(nil), frame...)
}

var _ Transport = (*pipe)(nil)
