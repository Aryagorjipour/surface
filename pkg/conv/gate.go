package conv

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// Gate admits handshake and resume frames for live conversations.
type Gate struct {
	mu          sync.Mutex
	live        map[string]*session.Session
	invites     map[string]invite
	extra       map[string]bool
	readable    func(requestID string) bool
	until       func(requestID string) time.Time
	bootstrapOK func(requestID string) bool
	tracer      trace.Tracer
	policy      LivePolicy
}

type invite struct {
	caller   string
	target   string
	callerID string
	targetID string
	key      session.HandshakeKey
}

// NewGate returns a Gate. A nil TracerProvider uses a no-op provider.
func NewGate(tp trace.TracerProvider) *Gate {
	if tp == nil {
		tp = noop.NewTracerProvider()
	}
	return &Gate{tracer: tp.Tracer(tracerName)}
}

// Remember stores the handshake invite for requestID.
func (g *Gate) Remember(requestID, callerKey, targetKey, callerID, targetID string, key session.HandshakeKey) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.invites == nil {
		g.invites = make(map[string]invite)
	}
	g.invites[requestID] = invite{caller: callerKey, target: targetKey, callerID: callerID, targetID: targetID, key: key}
}

// Session returns the admitted session for requestID.
func (g *Gate) Session(requestID string) *session.Session {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.live[requestID]
}

// IDOf returns the request id that owns sess.
func (g *Gate) IDOf(sess *session.Session) string {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, s := range g.live {
		if s == sess {
			return id
		}
	}
	return ""
}

// SetReadable sets the callback that reports whether a request is still accepted.
func (g *Gate) SetReadable(fn func(requestID string) bool) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.readable = fn
	g.mu.Unlock()
}

// SetUntil sets the callback that returns a resume deadline for a request.
func (g *Gate) SetUntil(fn func(requestID string) time.Time) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.until = fn
	g.mu.Unlock()
}

// SetBootstrapOK sets the callback that reports whether a bootstrap re-admit is allowed.
func (g *Gate) SetBootstrapOK(fn func(requestID string) bool) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.bootstrapOK = fn
	g.mu.Unlock()
}

// DialAdmitted writes a wire-v3 offer on conn and finishes the dialer handshake.
// A close or timeout before any reply returns [session.ErrNeedV2Fallback].
// A received reply that fails is a hard refuse and is not retried as wire-v2.
func (g *Gate) DialAdmitted(ctx context.Context, conn transport.Transport, requestID, callerKey, targetKey, callerID, targetID string, key session.HandshakeKey) (*session.Session, error) {
	return g.dialOnce(ctx, conn, requestID, callerKey, targetKey, callerID, targetID, key, true)
}

// DialAdmittedV2 writes a classical wire-v2 offer on conn.
func (g *Gate) DialAdmittedV2(ctx context.Context, conn transport.Transport, requestID, callerKey, targetKey, callerID, targetID string, key session.HandshakeKey) (*session.Session, error) {
	if refuse := g.livePolicy().refuseClassical(targetID); refuse != nil {
		return nil, refuse
	}
	return g.dialOnce(ctx, conn, requestID, callerKey, targetKey, callerID, targetID, key, false)
}

// AcceptAdmitted reads an offer on conn and finishes the listener handshake.
func (g *Gate) AcceptAdmitted(ctx context.Context, conn transport.Transport, requestID, callerKey, targetKey, callerID, targetID string, key session.HandshakeKey, ready func(*session.Session)) error {
	msg, err := conn.Read(ctx)
	if err != nil {
		return err
	}
	return g.finishAdmit(ctx, conn, msg, requestID, callerKey, targetKey, callerID, targetID, key, ready)
}

// AlreadyAdmitted reports whether requestID already has a live session that cannot be re-admitted.
func (g *Gate) AlreadyAdmitted(id string) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	_, exists := g.live[id]
	used := g.extra[id]
	allow := g.bootstrapOK
	g.mu.Unlock()
	if !exists {
		return false
	}
	if allow != nil && allow(id) && !used {
		return false
	}
	return true
}

// Admit records sess as the live session for id.
func (g *Gate) Admit(id string, sess *session.Session) error {
	if g == nil || sess == nil {
		return fmt.Errorf("refused")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.live == nil {
		g.live = map[string]*session.Session{}
	}
	if _, exists := g.live[id]; exists {
		allow := g.bootstrapOK
		if g.extra[id] || allow == nil || !allow(id) {
			return fmt.Errorf("refused")
		}
		if g.extra == nil {
			g.extra = map[string]bool{}
		}
		g.extra[id] = true
	}
	g.live[id] = sess
	return nil
}

func (g *Gate) finishAdmit(ctx context.Context, conn transport.Transport, msg []byte, requestID, callerKey, targetKey, callerID, targetID string, key session.HandshakeKey, ready func(*session.Session)) error {
	_, span := g.startAcceptSpan(ctx)
	status := "refused"
	defer endAcceptSpan(&span, &status)
	g.mu.Lock()
	check := g.readable
	g.mu.Unlock()
	if check != nil && !check(requestID) {
		_ = conn.Close()
		return fmt.Errorf("refused")
	}
	if offerWire(msg) == session.WireVersion {
		if err := g.livePolicy().refuseClassical(callerID); err != nil {
			_ = conn.Close()
			return err
		}
	}
	reply, sess, err := session.AcceptOffer(msg, requestID, callerKey, targetKey, callerID, targetID, key, g.AlreadyAdmitted(requestID))
	if err != nil {
		_ = conn.Close()
		return err
	}
	if session.Hybrid(sess) {
		g.livePolicy().record(callerID)
	} else {
		g.livePolicy().say(session.ClassicalFallbackNotice)
	}
	if err := conn.Write(ctx, reply); err != nil {
		return err
	}
	if err := g.Admit(requestID, sess); err != nil {
		_ = conn.Close()
		return err
	}
	status = "accepted"
	endAcceptSpan(&span, &status)
	if ready != nil {
		ready(sess)
	}
	return nil
}

// Take reads the first handshake or resume frame on conn.
func (g *Gate) Take(ctx context.Context, conn transport.Transport, now, deadline time.Time, ready func(*session.Session)) (*session.Session, error) {
	msg, err := conn.Read(ctx)
	if err != nil {
		return nil, err
	}
	if len(msg) == 0 {
		return g.refuseAccept(ctx, conn)
	}
	switch msg[0] {
	case 0x01:
		id, caller, err := session.OfferNames(msg)
		if err != nil {
			return g.refuseAccept(ctx, conn)
		}
		g.mu.Lock()
		inv, ok := g.invites[id]
		g.mu.Unlock()
		if !ok || inv.caller != caller {
			return g.refuseAccept(ctx, conn)
		}
		if err := g.finishAdmit(ctx, conn, msg, id, caller, inv.target, inv.callerID, inv.targetID, inv.key, ready); err != nil {
			return nil, err
		}
		return g.Session(id), nil
	case 0x05:
		id, _, _, _, err := resumeID(msg)
		if err != nil {
			g.recordRefused(ctx)
			_ = conn.Close()
			return nil, err
		}
		sess := g.Session(id)
		d := deadline
		g.mu.Lock()
		until := g.until
		g.mu.Unlock()
		if until != nil {
			if u := until(id); !u.IsZero() {
				d = u
			}
		}
		reply, err := session.AcceptResume(sess, msg, now, d)
		if err != nil {
			g.recordRefused(ctx)
			_ = conn.Close()
			return nil, err
		}
		if err := conn.Write(ctx, reply); err != nil {
			return nil, err
		}
		for _, frame := range session.Pending(sess) {
			if err := conn.Write(ctx, frame); err != nil {
				return nil, err
			}
		}
		return sess, nil
	default:
		return g.refuseAccept(ctx, conn)
	}
}

func (g *Gate) refuseAccept(ctx context.Context, conn transport.Transport) (*session.Session, error) {
	g.recordRefused(ctx)
	_ = conn.Close()
	return nil, fmt.Errorf("refused")
}

func (g *Gate) recordRefused(ctx context.Context) {
	_, span := g.startAcceptSpan(ctx)
	status := "refused"
	endAcceptSpan(&span, &status)
}

func (g *Gate) startAcceptSpan(ctx context.Context) (context.Context, trace.Span) {
	tr := g.tracer
	if tr == nil {
		tr = noop.NewTracerProvider().Tracer(tracerName)
	}
	return tr.Start(ctx, "websocket accept")
}

func endAcceptSpan(span *trace.Span, status *string) {
	if span == nil || *span == nil {
		return
	}
	current := *span
	*span = nil
	value := "refused"
	if status != nil && *status != "" {
		value = *status
	}
	current.SetAttributes(
		attribute.String("endpoint", "websocket accept"),
		attribute.String("status", value),
	)
	current.End()
}

func resumeID(msg []byte) (string, uint64, uint64, []byte, error) {
	return splitResumeLocal(msg)
}

// PushResume writes a resume offer, pending frames, and queued lines on conn.
func PushResume(ctx context.Context, conn transport.Transport, sess *session.Session, now, deadline time.Time, lines []string) error {
	offer, err := session.ResumeOffer(sess)
	if err != nil {
		return err
	}
	if err := conn.Write(ctx, offer); err != nil {
		return err
	}
	reply, err := conn.Read(ctx)
	if err != nil {
		return err
	}
	if _, err := session.AcceptResume(sess, reply, now, deadline); err != nil {
		_ = conn.Close()
		return err
	}
	for _, frame := range session.Pending(sess) {
		if err := conn.Write(ctx, frame); err != nil {
			return err
		}
	}
	for _, line := range lines {
		frame, err := session.Seal(sess, line, session.Highest(sess))
		if err != nil {
			return err
		}
		if err := conn.Write(ctx, frame); err != nil {
			return err
		}
	}
	return nil
}

func splitResumeLocal(msg []byte) (string, uint64, uint64, []byte, error) {
	if len(msg) < 2+2 || (msg[1] != session.WireVersion && msg[1] != session.WireVersionV3) {
		return "", 0, 0, nil, fmt.Errorf("refused")
	}
	idLen := int(msg[2])<<8 | int(msg[3])
	if len(msg) < 4+idLen {
		return "", 0, 0, nil, fmt.Errorf("refused")
	}
	return string(msg[4 : 4+idLen]), 0, 0, nil, nil
}
