package transportadapters

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Aryagorjipour/surface/pkg/transport"
	"github.com/coder/websocket"
)

const (
	wsPingInterval = 30 * time.Second
	wsPongBudget   = 10 * time.Second
	wsWriteBudget  = 10 * time.Second
	wsFrameBuffer  = 16
)

var (
	testPingInterval atomic.Int64
	testPongBudget   atomic.Int64
	testWriteBudget  atomic.Int64
)

func pingInterval() time.Duration {
	if n := testPingInterval.Load(); n > 0 {
		return time.Duration(n)
	}
	return wsPingInterval
}

func pongBudget() time.Duration {
	if n := testPongBudget.Load(); n > 0 {
		return time.Duration(n)
	}
	return wsPongBudget
}

func writeBudget() time.Duration {
	if n := testWriteBudget.Load(); n > 0 {
		return time.Duration(n)
	}
	return wsWriteBudget
}

// SetTestWSTimings shortens WebSocket keepalive and write budgets in tests.
// A zero duration leaves that budget unchanged. The returned function restores
// the previous values.
func SetTestWSTimings(ping, pong, write time.Duration) func() {
	prevPing, prevPong, prevWrite := testPingInterval.Load(), testPongBudget.Load(), testWriteBudget.Load()
	if ping > 0 {
		testPingInterval.Store(int64(ping))
	}
	if pong > 0 {
		testPongBudget.Store(int64(pong))
	}
	if write > 0 {
		testWriteBudget.Store(int64(write))
	}
	return func() {
		testPingInterval.Store(prevPing)
		testPongBudget.Store(prevPong)
		testWriteBudget.Store(prevWrite)
	}
}

// WebSocket is a [transport.Transport] over one coder/websocket connection.
// coder/websocket delivers pongs only while a Read is active. The adapter
// keeps that Read in flight from wrap until Close, so handshake handoff,
// resume, and an idle chat all process pings and pongs.
//
// A cancelled or timed-out Read closes the connection, matching the previous
// adapter contract. A consumer that stops reading for longer than the pong
// budget, while the peer keeps sending more than 16 frames, fills the pump
// buffer and is closed by the keepalive. The chat read loop always reads.
type WebSocket struct {
	conn    *websocket.Conn
	stop    chan struct{}
	frames  chan []byte
	once    sync.Once
	readMu  sync.Mutex
	readErr error
	ping    time.Duration
	pong    time.Duration
	write   time.Duration
}

// WrapWebSocket returns a Transport that reads and writes binary frames on conn.
func WrapWebSocket(conn *websocket.Conn) *WebSocket {
	w := &WebSocket{
		conn:   conn,
		stop:   make(chan struct{}),
		frames: make(chan []byte, wsFrameBuffer),
		ping:   pingInterval(),
		pong:   pongBudget(),
		write:  writeBudget(),
	}
	if conn != nil {
		go w.readPump()
		go w.keepalive()
	}
	return w
}

func (w *WebSocket) readPump() {
	defer close(w.frames)
	for {
		_, data, err := w.conn.Read(context.Background())
		if err != nil {
			w.setReadErr(err)
			w.halt()
			return
		}
		frame := append([]byte(nil), data...)
		select {
		case w.frames <- frame:
		case <-w.stop:
			return
		}
	}
}

func (w *WebSocket) setReadErr(err error) {
	w.readMu.Lock()
	if w.readErr == nil {
		w.readErr = err
	}
	w.readMu.Unlock()
}

func (w *WebSocket) readError() error {
	w.readMu.Lock()
	defer w.readMu.Unlock()
	if w.readErr != nil {
		return w.readErr
	}
	return transport.ErrClosed
}

// Read returns the next binary frame.
func (w *WebSocket) Read(ctx context.Context) ([]byte, error) {
	if w == nil || w.conn == nil {
		return nil, transport.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		_ = w.Close()
		return nil, err
	}
	select {
	case frame, ok := <-w.frames:
		if !ok {
			return nil, w.readError()
		}
		return frame, nil
	default:
	}
	select {
	case <-ctx.Done():
		_ = w.Close()
		return nil, ctx.Err()
	case frame, ok := <-w.frames:
		if !ok {
			return nil, w.readError()
		}
		return frame, nil
	}
}

// Write sends one binary frame.
func (w *WebSocket) Write(ctx context.Context, frame []byte) error {
	if w == nil || w.conn == nil {
		return transport.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	budget := w.write
	if budget <= 0 {
		budget = writeBudget()
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	return w.conn.Write(ctx, websocket.MessageBinary, frame)
}

// Close closes the WebSocket and stops keepalive.
func (w *WebSocket) Close() error {
	if w == nil || w.conn == nil {
		return nil
	}
	w.halt()
	return w.conn.CloseNow()
}

func (w *WebSocket) halt() {
	w.once.Do(func() {
		close(w.stop)
	})
}

func (w *WebSocket) keepalive() {
	interval := w.ping
	if interval <= 0 {
		interval = pingInterval()
	}
	budget := w.pong
	if budget <= 0 {
		budget = pongBudget()
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-w.stop:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), budget)
			err := w.conn.Ping(ctx)
			cancel()
			if err != nil {
				select {
				case <-w.stop:
					return
				default:
				}
				slog.Info("websocket ping failed", "err", err)
				_ = w.Close()
				return
			}
		}
	}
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
