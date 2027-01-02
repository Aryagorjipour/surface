package conv

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
)

// LivePolicy controls wire-v3 negotiation, known-v3 pins, and strict PQ-only mode.
type LivePolicy struct {
	// PQOnly refuses classical wire-v2 in both dialer and listener roles.
	PQOnly bool
	// KnownV3 reports whether peerIdentity already completed wire-v3.
	KnownV3 func(peerIdentity string) bool
	// RecordV3 persists that peerIdentity completed wire-v3.
	RecordV3 func(peerIdentity string)
	// Say reports a user-facing handshake line.
	Say func(text string)
}

func (p LivePolicy) say(text string) {
	if p.Say != nil && text != "" {
		p.Say(text)
	}
}

func (p LivePolicy) known(peer string) bool {
	return p.KnownV3 != nil && peer != "" && p.KnownV3(peer)
}

func (p LivePolicy) refuseClassical(peer string) error {
	if p.PQOnly {
		return fmt.Errorf("%w: %s", session.ErrClassicalRefused, session.StrictPQOnlyReason)
	}
	if p.known(peer) {
		return fmt.Errorf("%w: %s", session.ErrClassicalRefused, session.KnownV3Reason)
	}
	return nil
}

func (p LivePolicy) record(peer string) {
	if p.RecordV3 != nil && peer != "" {
		p.RecordV3(peer)
	}
}

// SetLivePolicy installs handshake negotiation policy on the gate.
func (g *Gate) SetLivePolicy(p LivePolicy) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.policy = p
	g.mu.Unlock()
}

func (g *Gate) livePolicy() LivePolicy {
	if g == nil {
		return LivePolicy{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.policy
}

func hardLiveError(err error) bool {
	return errors.Is(err, session.ErrV3Handshake) || errors.Is(err, session.ErrClassicalRefused)
}

// DialLive offers wire-v3 on the first carrier. Fallback to wire-v2 happens only
// when that carrier closes or times out before any reply frame arrives.
func (g *Gate) DialLive(ctx context.Context, dial func(context.Context) (transport.Transport, error), requestID, callerKey, targetKey, callerID, targetID string, key session.HandshakeKey) (transport.Transport, *session.Session, error) {
	if g == nil || dial == nil {
		return nil, nil, fmt.Errorf("refused")
	}
	conn, err := dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	sess, err := g.dialOnce(ctx, conn, requestID, callerKey, targetKey, callerID, targetID, key, true)
	if err == nil {
		return conn, sess, nil
	}
	_ = conn.Close()
	if !errors.Is(err, session.ErrNeedV2Fallback) {
		return nil, nil, err
	}
	if refuse := g.livePolicy().refuseClassical(targetID); refuse != nil {
		return nil, nil, refuse
	}
	conn, err = dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	sess, err = g.dialOnce(ctx, conn, requestID, callerKey, targetKey, callerID, targetID, key, false)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, sess, nil
}

func (g *Gate) dialOnce(ctx context.Context, conn transport.Transport, requestID, callerKey, targetKey, callerID, targetID string, key session.HandshakeKey, hybrid bool) (*session.Session, error) {
	var (
		msg []byte
		st  *session.Handshake
		err error
	)
	if hybrid {
		msg, st, err = session.Offer(requestID, callerKey, targetKey, callerID, targetID, key)
	} else {
		msg, st, err = session.OfferV2(requestID, callerKey, targetKey, callerID, targetID, key)
	}
	if err != nil {
		return nil, err
	}
	if err := conn.Write(ctx, msg); err != nil {
		if hybrid {
			return nil, fmt.Errorf("%w: %v", session.ErrNeedV2Fallback, err)
		}
		return nil, err
	}
	reply, err := conn.Read(ctx)
	if err != nil {
		if hybrid {
			return nil, fmt.Errorf("%w: %v", session.ErrNeedV2Fallback, err)
		}
		return nil, err
	}
	sess, err := session.FinishOffer(reply, st)
	if err != nil {
		return nil, err
	}
	g.observeLive(sess, targetID)
	return sess, nil
}

func v3ShapedReply(msg []byte) bool {
	return len(msg) >= 2 && msg[0] == 0x02 && msg[1] == session.WireVersionV3
}

func offerWire(msg []byte) byte {
	if len(msg) < 2 {
		return 0
	}
	return msg[1]
}

func (n *Node) livePolicy() LivePolicy {
	if n == nil || n.gate == nil {
		return LivePolicy{}
	}
	return n.gate.livePolicy()
}

func (g *Gate) observeLive(sess *session.Session, peer string) {
	if g == nil || sess == nil {
		return
	}
	if session.Hybrid(sess) {
		g.livePolicy().record(peer)
		return
	}
	g.mu.Lock()
	if g.noticed == nil {
		g.noticed = map[string]bool{}
	}
	shown := g.noticed[peer]
	if peer != "" {
		g.noticed[peer] = true
	}
	g.mu.Unlock()
	if !shown {
		g.livePolicy().say(session.ClassicalFallbackNotice)
	}
}

func (n *Node) noteLiveSession(sess *session.Session, peer string) {
	if n == nil || n.gate == nil {
		return
	}
	n.gate.observeLive(sess, peer)
}

func (n *Node) icePathV2(ctx context.Context, id, caller, target string, proof session.HandshakeKey) {
	if refuse := n.livePolicy().refuseClassical(targetPublic(n, id, target)); refuse != nil {
		n.say(refuse.Error())
		return
	}
	ice := n.iceDialer()
	if ice == nil {
		return
	}
	link, err := ice.Establish(ctx, ICEConnect{RequestID: id, Controlling: true, Key: proof})
	if err != nil || link == nil {
		return
	}
	owned := true
	defer func() {
		if owned {
			_ = link.Close()
		}
	}()
	callerID, targetID := n.handshakeIDs(id)
	sess, err := n.streamHandshake(ctx, link, id, caller, target, callerID, targetID, proof, false)
	if err != nil {
		if hardLiveError(err) {
			n.say(err.Error())
		}
		return
	}
	if n.beginChat(link, sess, true, "", ConvID(id), target, false, time.Time{}) {
		owned = false
		n.say(ConnectedPrompt(true))
	}
}

func targetPublic(n *Node, id, target string) string {
	_, targetID := n.handshakeIDs(id)
	if targetID != "" {
		return targetID
	}
	return target
}

func (n *Node) relayPathV2(ctx context.Context, id, caller, target string, proof session.HandshakeKey) {
	if refuse := n.livePolicy().refuseClassical(targetPublic(n, id, target)); refuse != nil {
		n.say(refuse.Error())
		return
	}
	relay := n.relayDialer()
	if relay == nil {
		return
	}
	n.mu.Lock()
	identity := n.cfg.Identity
	n.mu.Unlock()
	token, err := DeriveRelayToken(identity, target, id, caller, target)
	if err != nil {
		return
	}
	link, err := relay.Dial(ctx, token)
	if err != nil {
		return
	}
	owned := true
	defer func() {
		if owned {
			_ = link.Close()
		}
	}()
	callerID, targetID := n.handshakeIDs(id)
	sess, err := n.streamHandshake(ctx, link, id, caller, target, callerID, targetID, proof, false)
	if err != nil {
		if hardLiveError(err) {
			n.say(err.Error())
		}
		return
	}
	if n.beginChat(link, sess, true, "", ConvID(id), target, true, deadlineOf(ctx)) {
		owned = false
		n.say(ConnectedPrompt(true))
	}
}

func (n *Node) streamHandshake(ctx context.Context, link transport.Transport, id, caller, target, callerID, targetID string, proof session.HandshakeKey, hybrid bool) (*session.Session, error) {
	var (
		msg []byte
		st  *session.Handshake
		err error
	)
	if hybrid {
		msg, st, err = session.Offer(id, caller, target, callerID, targetID, proof)
	} else {
		if refuse := n.livePolicy().refuseClassical(targetID); refuse != nil {
			return nil, refuse
		}
		msg, st, err = session.OfferV2(id, caller, target, callerID, targetID, proof)
	}
	if err != nil {
		return nil, err
	}
	if err := link.Write(ctx, msg); err != nil {
		if hybrid {
			return nil, fmt.Errorf("%w: %v", session.ErrNeedV2Fallback, err)
		}
		return nil, err
	}
	reply, err := link.Read(ctx)
	if err != nil {
		if hybrid {
			return nil, fmt.Errorf("%w: %v", session.ErrNeedV2Fallback, err)
		}
		return nil, err
	}
	sess, err := session.FinishOffer(reply, st)
	if err != nil {
		return nil, err
	}
	n.noteLiveSession(sess, targetID)
	return sess, nil
}
