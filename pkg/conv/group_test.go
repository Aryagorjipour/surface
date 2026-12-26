package conv

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/Aryagorjipour/surface/pkg/transport"
)

func TestGroupFanoutThreePeers(t *testing.T) {
	net := setupGroupNet(t)
	report, err := net.a.group.SendText("hello-group")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Failed) != 0 {
		t.Fatalf("failed %#v", report.Failed)
	}
	if len(report.Delivered) != 2 {
		t.Fatalf("delivered %#v", report.Delivered)
	}

	evB := waitGroupEvent(t, net.b.group.Events(), GroupEvLine)
	evC := waitGroupEvent(t, net.c.group.Events(), GroupEvLine)
	if evB.Text != "hello-group" || evB.From != net.a.id {
		t.Fatalf("b got %#v", evB)
	}
	if evC.Text != "hello-group" || evC.From != net.a.id {
		t.Fatalf("c got %#v", evC)
	}
	assertNoGroupEvent(t, net.b.group.Events(), GroupEvLine)
	assertNoGroupEvent(t, net.c.group.Events(), GroupEvLine)
	assertNoGroupEvent(t, net.a.group.Events(), GroupEvLine)

	if err := net.ab.left.SendText("direct-still-works"); err != nil {
		t.Fatal(err)
	}
	direct := waitEvent(t, net.b.reg.Events(), EvPeerLine, net.ab.right.ID())
	if direct.Text != "direct-still-works" {
		t.Fatalf("1:1 line %q", direct.Text)
	}
}

func TestGroupRemoveMember(t *testing.T) {
	net := setupGroupNet(t)
	if err := net.a.group.RemoveMember(net.c.id); err != nil {
		t.Fatal(err)
	}
	evA := waitGroupEvent(t, net.a.group.Events(), GroupEvMemberRemove)
	evB := waitGroupEvent(t, net.b.group.Events(), GroupEvMemberRemove)
	if evA.Actor != net.a.id || evA.Target != net.c.id {
		t.Fatalf("a remove %#v", evA)
	}
	if evB.Actor != net.a.id || evB.Target != net.c.id {
		t.Fatalf("b remove %#v", evB)
	}
	if net.a.group.Has(net.c.id) || net.b.group.Has(net.c.id) {
		t.Fatal("c still listed after remove")
	}

	if _, err := net.a.group.SendText("after-remove"); err != nil {
		t.Fatal(err)
	}
	evBLine := waitGroupEvent(t, net.b.group.Events(), GroupEvLine)
	if evBLine.Text != "after-remove" {
		t.Fatalf("b got %#v", evBLine)
	}
	assertNoGroupEvent(t, net.c.group.Events(), GroupEvLine)
}

func TestGroupControlAuthentication(t *testing.T) {
	net := setupGroupNet(t)
	before := memberSet(net.b.group)

	ctrl := signedControl(t, net.a, groupOpRemove, net.c.id, nil, 1)
	payload, err := encodeGroupControl(ctrl)
	if err != nil {
		t.Fatal(err)
	}

	tampered := ctrl
	tampered.Sig = append([]byte(nil), ctrl.Sig...)
	tampered.Sig[0] ^= 0xff
	badSig, err := encodeGroupControl(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := net.b.group.HandleIncoming(net.a.id, badSig); !errors.Is(err, ErrInvalidGroupControl) {
		t.Fatalf("tampered sig: %v", err)
	}
	if !sameMembers(before, memberSet(net.b.group)) {
		t.Fatal("tampered control changed membership")
	}

	forged := signedControl(t, net.c, groupOpRemove, net.b.id, nil, 1)
	forged.Actor = net.a.id
	forged.Sig = net.c.signer.Sign(forged.signedBytes())
	forgedPayload, err := encodeGroupControl(forged)
	if err != nil {
		t.Fatal(err)
	}
	if err := net.a.group.HandleIncoming(net.c.id, forgedPayload); !errors.Is(err, ErrUnauthorizedGroupControl) {
		t.Fatalf("forged actor: %v", err)
	}
	if !net.a.group.Has(net.b.id) || !net.a.group.Has(net.c.id) {
		t.Fatal("forged actor mutated a")
	}

	outsider := newGroupPeer(t)
	outsiderCtrl := groupControl{
		Group:  net.a.group.ID(),
		Seq:    1,
		Op:     groupOpRemove,
		Actor:  outsider.id,
		Target: net.b.id,
		Time:   time.Now().Unix(),
		Nonce:  bytes.Repeat([]byte{7}, groupNonceLen),
	}
	outsiderCtrl.Sig = outsider.signer.Sign(outsiderCtrl.signedBytes())
	outsiderPayload, err := encodeGroupControl(outsiderCtrl)
	if err != nil {
		t.Fatal(err)
	}
	if err := net.a.group.HandleIncoming(outsider.id, outsiderPayload); !errors.Is(err, ErrUnauthorizedGroupControl) {
		t.Fatalf("non-member: %v", err)
	}
	if !net.a.group.Has(net.b.id) {
		t.Fatal("non-member mutated membership")
	}

	if err := net.b.group.HandleIncoming(net.a.id, payload); err != nil {
		t.Fatal(err)
	}
	if net.b.group.Has(net.c.id) {
		t.Fatal("valid remove did not apply")
	}
	if err := net.b.group.HandleIncoming(net.a.id, payload); !errors.Is(err, ErrInvalidGroupControl) {
		t.Fatalf("replay: %v", err)
	}
	if net.b.group.Has(net.c.id) {
		t.Fatal("replay restored membership")
	}
}

func TestGroupCapAndOffline(t *testing.T) {
	self, err := NewEd25519Signer()
	if err != nil {
		t.Fatal(err)
	}
	selfID := "self-member"
	members := []GroupMember{{ID: selfID, SignPub: self.Public()}}
	for i := 0; i < MaxGroupMembers-1; i++ {
		signer, err := NewEd25519Signer()
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, GroupMember{ID: "peer-" + strconv.Itoa(i), SignPub: signer.Public()})
	}
	g, err := NewGroup("cap-group", selfID, self, members, 0)
	if err != nil {
		t.Fatal(err)
	}
	if g.Max() != MaxGroupMembers {
		t.Fatalf("max %d", g.Max())
	}
	extra, err := NewEd25519Signer()
	if err != nil {
		t.Fatal(err)
	}
	if err := g.AddMember(GroupMember{ID: "overflow", SignPub: extra.Public()}); !errors.Is(err, ErrGroupFull) {
		t.Fatalf("cap: %v", err)
	}

	net := setupGroupNet(t)
	net.ac.left.CloseLive()
	waitEvent(t, net.a.reg.Events(), EvBroke, net.ac.left.ID())
	report, err := net.a.group.SendText("still-for-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Failed) != 1 || report.Failed[0].Peer != net.c.id {
		t.Fatalf("offline report %#v", report)
	}
	evB := waitGroupEvent(t, net.b.group.Events(), GroupEvLine)
	if evB.Text != "still-for-b" {
		t.Fatalf("b got %#v", evB)
	}
	assertNoGroupEvent(t, net.c.group.Events(), GroupEvLine)
}

func TestGroupPairwiseIsolation(t *testing.T) {
	net := setupGroupNet(t)
	if _, err := net.a.group.SendText("pair-secret"); err != nil {
		t.Fatal(err)
	}
	waitGroupEvent(t, net.b.group.Events(), GroupEvLine)
	waitGroupEvent(t, net.c.group.Events(), GroupEvLine)

	ab := chatFrames(net.ab.capture.Frames())
	ac := chatFrames(net.ac.capture.Frames())
	if len(ab) == 0 || len(ac) == 0 {
		t.Fatalf("missing chat frames ab=%d ac=%d", len(ab), len(ac))
	}
	if bytes.Equal(ab[len(ab)-1], ac[len(ac)-1]) {
		t.Fatal("pairwise ciphertexts matched")
	}
	plain, display, err := session.Open(net.ab.rightSess, ac[len(ac)-1])
	if err == nil && display && plain != "" {
		t.Fatal("b opened c pairwise ciphertext")
	}
}

type groupPeer struct {
	id     string
	signer GroupSigner
	priv   *ecdh.PrivateKey
	reg    *Registry
	group  *Group
}

type groupPair struct {
	left      *Conversation
	right     *Conversation
	leftSess  *session.Session
	rightSess *session.Session
	capture   *captureConn
}

type groupNet struct {
	a, b, c    groupPeer
	ab, ac, bc groupPair
}

func setupGroupNet(t *testing.T) groupNet {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	t.Cleanup(cancel)

	a := newGroupPeer(t)
	b := newGroupPeer(t)
	c := newGroupPeer(t)
	members := []GroupMember{
		{ID: a.id, SignPub: a.signer.Public()},
		{ID: b.id, SignPub: b.signer.Public()},
		{ID: c.id, SignPub: c.signer.Public()},
	}
	var err error
	a.group, err = NewGroup("g1", a.id, a.signer, members, 0)
	if err != nil {
		t.Fatal(err)
	}
	b.group, err = NewGroup("g1", b.id, b.signer, members, 0)
	if err != nil {
		t.Fatal(err)
	}
	c.group, err = NewGroup("g1", c.id, c.signer, members, 0)
	if err != nil {
		t.Fatal(err)
	}
	a.reg = NewRegistry(ctx, 4, time.Minute)
	b.reg = NewRegistry(ctx, 4, time.Minute)
	c.reg = NewRegistry(ctx, 4, time.Minute)

	ab := connectPair(t, ctx, a, b, a.reg, b.reg, "req-ab")
	ac := connectPair(t, ctx, a, c, a.reg, c.reg, "req-ac")
	bc := connectPair(t, ctx, b, c, b.reg, c.reg, "req-bc")

	bind := func(g *Group, conv *Conversation) {
		t.Helper()
		if err := g.Bind(conv); err != nil {
			t.Fatal(err)
		}
	}
	bind(a.group, ab.left)
	bind(b.group, ab.right)
	bind(a.group, ac.left)
	bind(c.group, ac.right)
	bind(b.group, bc.left)
	bind(c.group, bc.right)
	return groupNet{a: a, b: b, c: c, ab: ab, ac: ac, bc: bc}
}

func newGroupPeer(t *testing.T) groupPeer {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519Signer()
	if err != nil {
		t.Fatal(err)
	}
	return groupPeer{id: session.PublicText(priv.PublicKey()), signer: signer, priv: priv}
}

func connectPair(t *testing.T, ctx context.Context, left, right groupPeer, leftReg, rightReg *Registry, requestID string) groupPair {
	t.Helper()
	leftKey, err := session.DeriveHandshakeKey(left.priv, right.priv.PublicKey(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	rightKey, err := session.DeriveHandshakeKey(right.priv, left.priv.PublicKey(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	pipeL, pipeR := transport.Pipe()
	capture := &captureConn{Transport: pipeL}
	t.Cleanup(func() {
		_ = capture.Close()
		_ = pipeR.Close()
	})

	gate := NewGate(nil)
	gate.Remember(requestID, left.id, right.id, left.id, right.id, rightKey)
	errCh := make(chan error, 1)
	go func() {
		_, err := gate.Take(ctx, pipeR, time.Now(), time.Time{}, func(*session.Session) {})
		errCh <- err
	}()
	dialerSess, err := gate.DialAdmitted(ctx, capture, requestID, left.id, right.id, left.id, right.id, leftKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	listenerSess := gate.Session(requestID)
	if dialerSess == nil || listenerSess == nil {
		t.Fatal("missing session")
	}
	leftConv, err := leftReg.Attach(AttachReq{ID: ConvID(requestID), Peer: right.id, Sess: dialerSess, Conn: capture, Dialer: true})
	if err != nil {
		t.Fatal(err)
	}
	rightConv, err := rightReg.Attach(AttachReq{ID: ConvID(requestID), Peer: left.id, Sess: listenerSess, Conn: pipeR})
	if err != nil {
		t.Fatal(err)
	}
	return groupPair{left: leftConv, right: rightConv, leftSess: dialerSess, rightSess: listenerSess, capture: capture}
}

func signedControl(t *testing.T, actor groupPeer, op groupOp, target string, targetPub ed25519.PublicKey, seq uint64) groupControl {
	t.Helper()
	ctrl := groupControl{
		Group:     "g1",
		Seq:       seq,
		Op:        op,
		Actor:     actor.id,
		Target:    target,
		TargetPub: append(ed25519.PublicKey(nil), targetPub...),
		Time:      time.Now().Unix(),
		Nonce:     bytes.Repeat([]byte{3}, groupNonceLen),
	}
	ctrl.Sig = actor.signer.Sign(ctrl.signedBytes())
	return ctrl
}

func waitGroupEvent(t *testing.T, events <-chan GroupEvent, kind GroupEvKind) GroupEvent {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.Kind == kind {
				return ev
			}
		case <-deadline:
			t.Fatalf("timeout waiting for group kind %d", kind)
			return GroupEvent{}
		}
	}
}

func assertNoGroupEvent(t *testing.T, events <-chan GroupEvent, kind GroupEvKind) {
	t.Helper()
	deadline := time.After(200 * time.Millisecond)
	for {
		select {
		case ev := <-events:
			if ev.Kind == kind {
				t.Fatalf("unexpected group event %#v", ev)
			}
		case <-deadline:
			return
		}
	}
}

func memberSet(g *Group) map[string]bool {
	out := make(map[string]bool)
	for _, id := range g.Members() {
		out[id] = true
	}
	return out
}

func sameMembers(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for id := range a {
		if !b[id] {
			return false
		}
	}
	return true
}

func chatFrames(frames [][]byte) [][]byte {
	var out [][]byte
	for _, frame := range frames {
		if len(frame) > 0 && frame[0] == 0x03 {
			out = append(out, frame)
		}
	}
	return out
}

type captureConn struct {
	transport.Transport
	mu     sync.Mutex
	frames [][]byte
}

func (c *captureConn) Write(ctx context.Context, frame []byte) error {
	c.mu.Lock()
	c.frames = append(c.frames, append([]byte(nil), frame...))
	c.mu.Unlock()
	return c.Transport.Write(ctx, frame)
}

func (c *captureConn) Frames() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.frames))
	copy(out, c.frames)
	return out
}
