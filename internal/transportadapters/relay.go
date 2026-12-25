package transportadapters

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/Aryagorjipour/surface/pkg/transport"
)

const (
	relayMagic      = "surface-relay-v2"
	relayTokenBytes = 32
)

// Relay is a length-prefixed [transport.Transport] over one TCP relay connection.
type Relay struct {
	conn net.Conn
	r    *bufio.Reader
}

// NewRelay returns a Transport that reads and writes length-prefixed frames on conn.
func NewRelay(conn net.Conn) *Relay {
	return &Relay{conn: conn, r: bufio.NewReader(conn)}
}

// Read returns the next length-prefixed frame.
func (r *Relay) Read(ctx context.Context) ([]byte, error) {
	if r == nil || r.conn == nil {
		return nil, transport.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		_ = r.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = r.Close() })
	defer stop()
	msg, err := ReadPrefix(r.r)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	return msg, nil
}

// Write sends one length-prefixed frame.
func (r *Relay) Write(ctx context.Context, frame []byte) error {
	if r == nil || r.conn == nil {
		return transport.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		_ = r.Close()
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = r.Close() })
	defer stop()
	return WritePrefix(r.conn, frame)
}

// Close closes the relay TCP connection.
func (r *Relay) Close() error {
	if r == nil || r.conn == nil {
		return nil
	}
	return r.conn.Close()
}

// RelayDialer dials a relay and writes the pairing header.
type RelayDialer struct {
	// Addr is the relay TCP address.
	Addr string
}

// Dial connects to the relay, writes token, and returns a framed Transport.
func (d *RelayDialer) Dial(ctx context.Context, token string) (transport.Transport, error) {
	if d == nil || d.Addr == "" {
		return nil, fmt.Errorf("refused")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", d.Addr)
	if err != nil {
		return nil, err
	}
	if err := WriteRelayHeader(conn, token); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return NewRelay(conn), nil
}

// ValidRelayToken reports whether token is a canonical unpadded base64url 32-byte value.
func ValidRelayToken(token string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != relayTokenBytes {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(raw) == token
}

// WriteRelayHeader writes the v2 magic and token.
func WriteRelayHeader(w io.Writer, token string) error {
	if !ValidRelayToken(token) {
		return fmt.Errorf("refused")
	}
	_, err := fmt.Fprintf(w, "%s\n%s\n", relayMagic, token)
	return err
}

// ReadRelayHeader reads the v2 magic and token.
func ReadRelayHeader(r *bufio.Reader) (string, error) {
	magic, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	if strings.TrimRight(magic, "\r\n") != relayMagic {
		return "", fmt.Errorf("refused")
	}
	token, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	token = strings.TrimRight(token, "\r\n")
	if !ValidRelayToken(token) {
		return "", fmt.Errorf("refused")
	}
	return token, nil
}

// WritePrefix writes a 4-byte length and the frame.
func WritePrefix(w io.Writer, msg []byte) error {
	if len(msg) < 1 || len(msg) > MaxCarrierMessage {
		return fmt.Errorf("refused")
	}
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(msg)))
	if _, err := w.Write(head[:]); err != nil {
		return err
	}
	_, err := w.Write(msg)
	return err
}

// ReadPrefix reads a 4-byte length and the frame.
func ReadPrefix(r io.Reader) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n < 1 || n > MaxCarrierMessage {
		return nil, fmt.Errorf("refused")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

var _ transport.Transport = (*Relay)(nil)
