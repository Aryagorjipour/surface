package transportadapters

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"time"

	"github.com/Aryagorjipour/surface/pkg/transport"
	"github.com/coder/websocket"
)

// WebSocket is a [transport.Transport] over one coder/websocket connection.
type WebSocket struct {
	conn *websocket.Conn
}

// WrapWebSocket returns a Transport that reads and writes binary frames on conn.
func WrapWebSocket(conn *websocket.Conn) *WebSocket {
	return &WebSocket{conn: conn}
}

// Read returns the next binary frame.
func (w *WebSocket) Read(ctx context.Context) ([]byte, error) {
	if w == nil || w.conn == nil {
		return nil, transport.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, data, err := w.conn.Read(ctx)
	return data, err
}

// Write sends one binary frame.
func (w *WebSocket) Write(ctx context.Context, frame []byte) error {
	if w == nil || w.conn == nil {
		return transport.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return w.conn.Write(ctx, websocket.MessageBinary, frame)
}

// Close closes the WebSocket.
func (w *WebSocket) Close() error {
	if w == nil || w.conn == nil {
		return nil
	}
	return w.conn.CloseNow()
}

// Direct dials a peer WebSocket listen address.
type Direct struct {
	// Secure selects wss.
	Secure bool
	// Roots is the TLS root pool used when Secure is set. Nil uses the system pool.
	Roots *x509.CertPool
	// Client, when set, is used for the WebSocket handshake.
	Client *http.Client
}

// Dial opens a WebSocket to addr and returns it as a Transport.
func (d *Direct) Dial(ctx context.Context, addr string) (transport.Transport, error) {
	if d == nil {
		d = &Direct{}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	client := d.Client
	if client == nil {
		client = defaultWSClient()
	}
	if d.Secure {
		tr := happyTransport()
		tr.TLSClientConfig = &tls.Config{RootCAs: d.Roots, MinVersion: tls.VersionTLS12}
		client = &http.Client{Transport: tr}
	}
	scheme := "ws"
	if d.Secure {
		scheme = "wss"
	}
	conn, _, err := websocket.Dial(ctx, scheme+"://"+addr, &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		return nil, err
	}
	return WrapWebSocket(conn), nil
}

func defaultWSClient() *http.Client {
	return &http.Client{Transport: happyTransport()}
}

func happyTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = happyDial
	return tr
}

func happyDial(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := net.Dialer{
		Timeout:       30 * time.Second,
		KeepAlive:     30 * time.Second,
		FallbackDelay: 300 * time.Millisecond,
	}
	return dialer.DialContext(ctx, network, addr)
}

var _ transport.Transport = (*WebSocket)(nil)
