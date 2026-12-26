package conv

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"time"
)

const (
	// MaxGroupMembers is the largest pairwise group, matching the 1–32 chat limit.
	MaxGroupMembers = 32

	groupEventBuf = 256
)

var (
	// ErrGroupFull is returned when adding a member would exceed the group cap.
	ErrGroupFull = errors.New("group is full")
	// ErrInvalidGroupControl is returned when a membership-change control message is malformed, unsigned, or replayed.
	ErrInvalidGroupControl = errors.New("invalid group control")
	// ErrUnauthorizedGroupControl is returned when a membership-change actor is forged or is not allowed to change membership.
	ErrUnauthorizedGroupControl = errors.New("unauthorized group control")
	// ErrNotGroupMember is returned when the local identity is not in the group.
	ErrNotGroupMember = errors.New("not a group member")
	// ErrUnknownGroupMember is returned when a membership operation names a peer who is not in the group.
	ErrUnknownGroupMember = errors.New("unknown group member")
	// ErrGroupMemberExists is returned when AddMember names a peer who is already in the group.
	ErrGroupMemberExists = errors.New("group member already present")
	// ErrNoGroupLink is returned when a remote member has no bound 1:1 conversation.
	ErrNoGroupLink = errors.New("no group link")
)

// GroupID is a pairwise group identifier.
type GroupID string

// GroupMember is one group participant.
// ID is the unpadded base64url X25519 identity public key.
// SignPub is the ed25519 public key that verifies membership-change control messages from ID.
type GroupMember struct {
	ID      string
	SignPub ed25519.PublicKey
}

// GroupSigner signs membership-change control messages for one member.
type GroupSigner interface {
	Public() ed25519.PublicKey
	Sign(msg []byte) []byte
}

type ed25519Signer struct {
	priv ed25519.PrivateKey
}

// NewEd25519Signer returns a GroupSigner backed by a fresh ed25519 key.
func NewEd25519Signer() (GroupSigner, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ed25519Signer{priv: priv}, nil
}

// Ed25519SignerFromKey returns a GroupSigner for priv.
func Ed25519SignerFromKey(priv ed25519.PrivateKey) (GroupSigner, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidGroupControl
	}
	return ed25519Signer{priv: append(ed25519.PrivateKey(nil), priv...)}, nil
}

func (s ed25519Signer) Public() ed25519.PublicKey {
	if len(s.priv) != ed25519.PrivateKeySize {
		return nil
	}
	return s.priv.Public().(ed25519.PublicKey)
}

func (s ed25519Signer) Sign(msg []byte) []byte {
	if len(s.priv) != ed25519.PrivateKeySize {
		return nil
	}
	return ed25519.Sign(s.priv, msg)
}

// MemberSendError is one failed pairwise delivery.
type MemberSendError struct {
	Peer string
	Err  error
}

// GroupSendReport is the result of a pairwise fan-out.
// Delivered lists remote members whose 1:1 conversation accepted the line.
// Failed lists remote members whose conversation was missing, closed, or otherwise unreachable.
type GroupSendReport struct {
	Delivered []string
	Failed    []MemberSendError
}

// GroupEvKind is a group event kind.
type GroupEvKind uint8

const (
	// GroupEvLine is a group text line from a remote member.
	GroupEvLine GroupEvKind = iota
	// GroupEvSelfLine is a local group text line that was fanned out.
	GroupEvSelfLine
	// GroupEvMemberAdd is an accepted add-member control message.
	GroupEvMemberAdd
	// GroupEvMemberRemove is an accepted remove-member control message.
	GroupEvMemberRemove
	// GroupEvLeave is an accepted leave control message.
	GroupEvLeave
)

// GroupEvent is one group event.
type GroupEvent struct {
	Group  GroupID
	Kind   GroupEvKind
	Actor  string
	Target string
	From   string
	Text   string
}

type groupLink interface {
	Peer() string
	SendGroup(payload string) error
}

// Group is a small pairwise chat. Each line is sealed once per remote member
// on that member's existing 1:1 conversation. Membership changes are ed25519-signed.
type Group struct {
	id     GroupID
	self   string
	signer GroupSigner
	max    int

	mu      sync.Mutex
	members map[string]ed25519.PublicKey
	links   map[string]groupLink
	lineSeq uint64
	ctrlSeq uint64
	seen    map[string]uint64
	ctrlAt  map[string]uint64
	events  chan GroupEvent
}

// NewGroup returns a Group. maxMembers below 1 or above MaxGroupMembers becomes MaxGroupMembers.
// members must include self, and self.SignPub must match signer.
func NewGroup(id GroupID, self string, signer GroupSigner, members []GroupMember, maxMembers int) (*Group, error) {
	if id == "" || self == "" || signer == nil {
		return nil, ErrInvalidGroupControl
	}
	pub := signer.Public()
	if len(pub) != ed25519.PublicKeySize {
		return nil, ErrInvalidGroupControl
	}
	if maxMembers < 1 || maxMembers > MaxGroupMembers {
		maxMembers = MaxGroupMembers
	}
	g := &Group{
		id:      id,
		self:    self,
		signer:  signer,
		max:     maxMembers,
		members: make(map[string]ed25519.PublicKey, len(members)),
		links:   make(map[string]groupLink),
		seen:    make(map[string]uint64),
		ctrlAt:  make(map[string]uint64),
		events:  make(chan GroupEvent, groupEventBuf),
	}
	for _, m := range members {
		if m.ID == "" || len(m.SignPub) != ed25519.PublicKeySize {
			return nil, ErrInvalidGroupControl
		}
		if _, ok := g.members[m.ID]; ok {
			return nil, ErrGroupMemberExists
		}
		g.members[m.ID] = append(ed25519.PublicKey(nil), m.SignPub...)
	}
	selfPub, ok := g.members[self]
	if !ok {
		return nil, ErrNotGroupMember
	}
	if !selfPub.Equal(pub) {
		return nil, ErrUnauthorizedGroupControl
	}
	if len(g.members) > g.max {
		return nil, ErrGroupFull
	}
	return g, nil
}

// ID returns the group id.
func (g *Group) ID() GroupID {
	if g == nil {
		return ""
	}
	return g.id
}

// Self returns the local member id.
func (g *Group) Self() string {
	if g == nil {
		return ""
	}
	return g.self
}

// Max returns the member cap.
func (g *Group) Max() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.max
}

// Members returns the current member ids in unsorted order.
func (g *Group) Members() []string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.members))
	for id := range g.members {
		out = append(out, id)
	}
	return out
}

// Has reports whether id is a current member.
func (g *Group) Has(id string) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.members[id]
	return ok
}

// Events returns the group event channel.
func (g *Group) Events() <-chan GroupEvent {
	if g == nil {
		return nil
	}
	return g.events
}

// Bind attaches the 1:1 conversation for c.Peer() and routes group frames from that conversation here.
func (g *Group) Bind(c *Conversation) error {
	if g == nil || c == nil || c.Peer() == "" || c.Peer() == g.self {
		return ErrNoGroupLink
	}
	g.mu.Lock()
	g.links[c.Peer()] = c
	g.mu.Unlock()
	c.SetGroupSink(g.HandleIncoming)
	return nil
}

// SendText seals line once per remote member on that member's 1:1 conversation.
// Delivery continues after a failed or offline member. The returned report lists those failures.
func (g *Group) SendText(line string) (GroupSendReport, error) {
	if g == nil {
		return GroupSendReport{}, ErrNotGroupMember
	}
	g.mu.Lock()
	if _, ok := g.members[g.self]; !ok {
		g.mu.Unlock()
		return GroupSendReport{}, ErrNotGroupMember
	}
	g.lineSeq++
	seq := g.lineSeq
	peers := g.remoteMembersLocked()
	links := g.copyLinksLocked(peers)
	g.mu.Unlock()

	payload, err := encodeGroupLine(g.id, g.self, seq, line)
	if err != nil {
		return GroupSendReport{}, err
	}
	report := g.fanout(peers, links, payload)
	g.emit(GroupEvent{Group: g.id, Kind: GroupEvSelfLine, From: g.self, Text: line})
	return report, nil
}

// AddMember adds m locally and broadcasts a signed add control message to current remote members.
func (g *Group) AddMember(m GroupMember) error {
	if g == nil {
		return ErrNotGroupMember
	}
	if m.ID == "" || len(m.SignPub) != ed25519.PublicKeySize {
		return ErrInvalidGroupControl
	}
	g.mu.Lock()
	if _, ok := g.members[g.self]; !ok {
		g.mu.Unlock()
		return ErrNotGroupMember
	}
	if _, ok := g.members[m.ID]; ok {
		g.mu.Unlock()
		return ErrGroupMemberExists
	}
	if len(g.members) >= g.max {
		g.mu.Unlock()
		return ErrGroupFull
	}
	g.mu.Unlock()
	return g.changeMembership(groupOpAdd, m.ID, m.SignPub)
}

// RemoveMember removes id locally and broadcasts a signed remove control message to current remote members, including id when a link exists.
func (g *Group) RemoveMember(id string) error {
	if g == nil {
		return ErrNotGroupMember
	}
	if id == "" || id == g.self {
		return ErrUnauthorizedGroupControl
	}
	g.mu.Lock()
	if _, ok := g.members[g.self]; !ok {
		g.mu.Unlock()
		return ErrNotGroupMember
	}
	if _, ok := g.members[id]; !ok {
		g.mu.Unlock()
		return ErrUnknownGroupMember
	}
	g.mu.Unlock()
	return g.changeMembership(groupOpRemove, id, nil)
}

// Leave removes the local member and broadcasts a signed leave control message to remaining remote members.
func (g *Group) Leave() error {
	if g == nil {
		return ErrNotGroupMember
	}
	g.mu.Lock()
	if _, ok := g.members[g.self]; !ok {
		g.mu.Unlock()
		return ErrNotGroupMember
	}
	g.mu.Unlock()
	return g.changeMembership(groupOpLeave, g.self, nil)
}

// HandleIncoming applies one group payload received from the authenticated 1:1 peer.
// A rejected control message does not change membership.
func (g *Group) HandleIncoming(from, payload string) error {
	if g == nil {
		return ErrInvalidGroupControl
	}
	kind, err := peekGroupKind(payload)
	if err != nil {
		return err
	}
	switch kind {
	case groupKindLine:
		return g.handleLine(from, payload)
	case groupKindControl:
		return g.handleControl(from, payload)
	default:
		return ErrInvalidGroupControl
	}
}

func (g *Group) changeMembership(op groupOp, target string, targetPub ed25519.PublicKey) error {
	g.mu.Lock()
	g.ctrlSeq++
	seq := g.ctrlSeq
	peers := g.remoteMembersLocked()
	if op == groupOpAdd && target != g.self {
		peers = appendUnique(peers, target)
	}
	links := g.copyLinksLocked(peers)
	g.mu.Unlock()

	nonce := make([]byte, groupNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ctrl := groupControl{
		Group:     g.id,
		Seq:       seq,
		Op:        op,
		Actor:     g.self,
		Target:    target,
		TargetPub: append(ed25519.PublicKey(nil), targetPub...),
		Time:      time.Now().Unix(),
		Nonce:     nonce,
	}
	sig := g.signer.Sign(ctrl.signedBytes())
	if len(sig) != ed25519.SignatureSize {
		return ErrInvalidGroupControl
	}
	ctrl.Sig = sig
	payload, err := encodeGroupControl(ctrl)
	if err != nil {
		return err
	}
	if err := g.applyControl(ctrl); err != nil {
		return err
	}
	g.fanout(peers, links, payload)
	return nil
}

func (g *Group) handleLine(from, payload string) error {
	line, err := decodeGroupLine(payload)
	if err != nil {
		return err
	}
	if line.Group != g.id || line.From != from || line.From == g.self {
		return ErrUnauthorizedGroupControl
	}
	g.mu.Lock()
	if _, ok := g.members[from]; !ok {
		g.mu.Unlock()
		return ErrUnauthorizedGroupControl
	}
	if _, ok := g.members[g.self]; !ok {
		g.mu.Unlock()
		return ErrNotGroupMember
	}
	if line.Seq == 0 || line.Seq <= g.seen[from] {
		g.mu.Unlock()
		return ErrInvalidGroupControl
	}
	g.seen[from] = line.Seq
	g.mu.Unlock()
	g.emit(GroupEvent{Group: g.id, Kind: GroupEvLine, From: from, Text: line.Text})
	return nil
}

func (g *Group) handleControl(from, payload string) error {
	ctrl, err := decodeGroupControl(payload)
	if err != nil {
		return ErrInvalidGroupControl
	}
	if ctrl.Group != g.id {
		return ErrInvalidGroupControl
	}
	if ctrl.Actor != from {
		return ErrUnauthorizedGroupControl
	}
	if len(ctrl.Sig) != ed25519.SignatureSize || len(ctrl.Nonce) != groupNonceLen {
		return ErrInvalidGroupControl
	}

	g.mu.Lock()
	actorPub, actorOK := g.members[ctrl.Actor]
	selfOK := false
	if _, ok := g.members[g.self]; ok {
		selfOK = true
	}
	last := g.ctrlAt[ctrl.Actor]
	g.mu.Unlock()

	if !selfOK {
		return ErrNotGroupMember
	}
	if !actorOK {
		return ErrUnauthorizedGroupControl
	}
	if !ed25519.Verify(actorPub, ctrl.signedBytes(), ctrl.Sig) {
		return ErrInvalidGroupControl
	}
	if ctrl.Seq == 0 || ctrl.Seq <= last {
		return ErrInvalidGroupControl
	}
	if err := g.authorizeControl(ctrl); err != nil {
		return err
	}
	if err := g.applyControl(ctrl); err != nil {
		return err
	}
	return nil
}

func (g *Group) authorizeControl(ctrl groupControl) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.members[ctrl.Actor]; !ok {
		return ErrUnauthorizedGroupControl
	}
	switch ctrl.Op {
	case groupOpAdd:
		if ctrl.Target == "" || len(ctrl.TargetPub) != ed25519.PublicKeySize {
			return ErrInvalidGroupControl
		}
		if _, ok := g.members[ctrl.Target]; ok {
			return ErrGroupMemberExists
		}
		if len(g.members) >= g.max {
			return ErrGroupFull
		}
	case groupOpRemove:
		if ctrl.Target == "" || ctrl.Target == ctrl.Actor {
			return ErrUnauthorizedGroupControl
		}
		if _, ok := g.members[ctrl.Target]; !ok {
			return ErrUnknownGroupMember
		}
	case groupOpLeave:
		if ctrl.Target != ctrl.Actor {
			return ErrUnauthorizedGroupControl
		}
	default:
		return ErrInvalidGroupControl
	}
	return nil
}

func (g *Group) applyControl(ctrl groupControl) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if ctrl.Seq <= g.ctrlAt[ctrl.Actor] {
		return ErrInvalidGroupControl
	}
	switch ctrl.Op {
	case groupOpAdd:
		if _, ok := g.members[ctrl.Target]; ok {
			return ErrGroupMemberExists
		}
		if len(g.members) >= g.max {
			return ErrGroupFull
		}
		g.members[ctrl.Target] = append(ed25519.PublicKey(nil), ctrl.TargetPub...)
	case groupOpRemove, groupOpLeave:
		if _, ok := g.members[ctrl.Target]; !ok {
			return ErrUnknownGroupMember
		}
		delete(g.members, ctrl.Target)
	default:
		return ErrInvalidGroupControl
	}
	g.ctrlAt[ctrl.Actor] = ctrl.Seq
	kind := GroupEvMemberAdd
	switch ctrl.Op {
	case groupOpRemove:
		kind = GroupEvMemberRemove
	case groupOpLeave:
		kind = GroupEvLeave
	}
	g.emitLocked(GroupEvent{Group: g.id, Kind: kind, Actor: ctrl.Actor, Target: ctrl.Target})
	return nil
}

func (g *Group) fanout(peers []string, links map[string]groupLink, payload string) GroupSendReport {
	type result struct {
		peer string
		err  error
	}
	out := make(chan result, len(peers))
	var wg sync.WaitGroup
	seen := make(map[string]bool, len(peers))
	for _, peer := range peers {
		if peer == "" || peer == g.self || seen[peer] {
			continue
		}
		seen[peer] = true
		link := links[peer]
		wg.Add(1)
		go func(peer string, link groupLink) {
			defer wg.Done()
			if link == nil {
				out <- result{peer: peer, err: ErrNoGroupLink}
				return
			}
			out <- result{peer: peer, err: link.SendGroup(payload)}
		}(peer, link)
	}
	go func() {
		wg.Wait()
		close(out)
	}()
	var report GroupSendReport
	for r := range out {
		if r.err != nil {
			report.Failed = append(report.Failed, MemberSendError{Peer: r.peer, Err: r.err})
			continue
		}
		report.Delivered = append(report.Delivered, r.peer)
	}
	return report
}

func (g *Group) remoteMembersLocked() []string {
	out := make([]string, 0, len(g.members))
	for id := range g.members {
		if id != g.self {
			out = append(out, id)
		}
	}
	return out
}

func (g *Group) copyLinksLocked(peers []string) map[string]groupLink {
	out := make(map[string]groupLink, len(peers))
	for _, peer := range peers {
		if link, ok := g.links[peer]; ok {
			out[peer] = link
		}
	}
	return out
}

func (g *Group) emit(ev GroupEvent) {
	if g == nil {
		return
	}
	select {
	case g.events <- ev:
	default:
	}
}

func (g *Group) emitLocked(ev GroupEvent) {
	select {
	case g.events <- ev:
	default:
	}
}

func appendUnique(ids []string, id string) []string {
	for _, existing := range ids {
		if existing == id {
			return ids
		}
	}
	return append(ids, id)
}
