package transportadapters

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"time"

	"github.com/Aryagorjipour/surface/pkg/transport"
)

// MaxCarrierMessage is the longest UDP or relay frame.
const MaxCarrierMessage = 2048

// UDP is a datagram [transport.Transport].
type UDP struct {
	conn  *net.UDPConn
	peer  *net.UDPAddr
	reasm *reassembler
}

// NewUDP returns a Transport that reads and writes datagrams on conn.
// peer may be nil until the first datagram arrives.
func NewUDP(conn *net.UDPConn, peer *net.UDPAddr) *UDP {
	return &UDP{conn: conn, peer: peer, reasm: newReassembler(MaxCarrierMessage)}
}

// Read returns the next datagram from the punched peer.
func (u *UDP) Read(ctx context.Context) ([]byte, error) {
	if u == nil || u.conn == nil {
		return nil, transport.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	buf := make([]byte, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(200 * time.Millisecond)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		if err := u.conn.SetReadDeadline(deadline); err != nil {
			return nil, err
		}
		n, addr, err := u.conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return nil, err
		}
		if n == 0 || n > MaxCarrierMessage {
			continue
		}
		if u.peer == nil && addr != nil {
			u.peer = addr
		}
		if u.reasm == nil {
			u.reasm = newReassembler(MaxCarrierMessage)
		}
		frame, ok := u.reasm.push(buf[:n], time.Now())
		if !ok {
			continue
		}
		return frame, nil
	}
}

// Write sends one datagram to the punched peer.
func (u *UDP) Write(ctx context.Context, frame []byte) error {
	if u == nil || u.conn == nil {
		return transport.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(frame) < 1 || len(frame) > MaxCarrierMessage || u.peer == nil {
		return fmt.Errorf("refused")
	}
	parts, err := datagramsForFrame(frame, frame, MaxCarrierMessage)
	if err != nil {
		return err
	}
	for _, part := range parts {
		if _, err := u.conn.WriteToUDP(part, u.peer); err != nil {
			return err
		}
	}
	return nil
}

// Close closes the UDP socket.
func (u *UDP) Close() error {
	if u == nil || u.conn == nil {
		return nil
	}
	return u.conn.Close()
}

// Punch opens a local UDP socket, posts tickets, and returns a datagram Transport.
type Punch struct {
	// Addr is the connector punch UDP address.
	Addr string
	// Every is the ticket retry interval. Zero uses 100ms.
	Every time.Duration
}

// Establish binds UDP, exchanges tickets, and returns a Transport aimed at the peer.
func (p *Punch) Establish(ctx context.Context, postTicket func(context.Context, string) string) (transport.Transport, string, error) {
	if p == nil || p.Addr == "" || postTicket == nil {
		return nil, "", fmt.Errorf("refused")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	every := p.Every
	if every <= 0 {
		every = 100 * time.Millisecond
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		return nil, "", err
	}
	keep := false
	defer func() {
		if !keep {
			_ = conn.Close()
		}
	}()
	dest, err := net.ResolveUDPAddr("udp", p.Addr)
	if err != nil {
		return nil, "", err
	}
	ticket := make([]byte, 16)
	if _, err := rand.Read(ticket); err != nil {
		return nil, "", err
	}
	text := hex.EncodeToString(ticket)
	var peer string
	tick := time.NewTicker(every)
	defer tick.Stop()
	for peer == "" {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		_, _ = conn.WriteToUDP(ticket, dest)
		peer = postTicket(ctx, text)
		if peer != "" {
			break
		}
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-tick.C:
		}
	}
	remote, err := net.ResolveUDPAddr("udp", peer)
	if err != nil {
		return nil, "", err
	}
	keep = true
	return NewUDP(conn, remote), peer, nil
}

var _ transport.Transport = (*UDP)(nil)
