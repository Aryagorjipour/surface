package main

import (
	"sort"
	"strings"

	"github.com/Aryagorjipour/surface/pkg/session"
)

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func copyBoolMap(in map[string]bool) map[string]bool {
	if len(in) == 0 {
		return map[string]bool{}
	}
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func copyStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func copyConvMap(in map[string]ConvID) map[string]ConvID {
	if len(in) == 0 {
		return map[string]ConvID{}
	}
	out := make(map[string]ConvID, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func copyPendingPins(in map[string]pendingPin) []pendingPin {
	if len(in) == 0 {
		return nil
	}
	out := make([]pendingPin, 0, len(in))
	for _, p := range in {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ref == out[j].ref {
			return out[i].oldKey < out[j].oldKey
		}
		return out[i].ref < out[j].ref
	})
	return out
}

func copyChannels(in []channelSnap) []channelSnap {
	if len(in) == 0 {
		return nil
	}
	out := make([]channelSnap, len(in))
	for i, ch := range in {
		out[i] = channelSnap{
			id:        ch.id,
			label:     ch.label,
			members:   copyStringSlice(ch.members),
			membersOK: ch.membersOK,
		}
	}
	return out
}

type deskSnapshot struct {
	labels           map[string]string
	liveIDs          map[string]ConvID
	liveResume       map[string]bool
	focused          bool
	focusedPeer      string
	focusedLines     []string
	statusLines      []string
	limitText        string
	limitLevel       toastLevel
	pending          []pendingPin
	sessionModes     map[string]string
	offlinePeers     map[string]bool
	verified         map[string]bool
	ownKey           string
	channels         []channelSnap
	identityMismatch bool
}

type snapshotMsg deskSnapshot

func (a *app) captureDeskSnapshot() deskSnapshot {
	snap := deskSnapshot{
		labels:       map[string]string{},
		liveIDs:      map[string]ConvID{},
		liveResume:   map[string]bool{},
		sessionModes: map[string]string{},
		offlinePeers: map[string]bool{},
		verified:     map[string]bool{},
	}
	if a == nil {
		return snap
	}
	a.refreshLimitWarning()
	a.mu.Lock()
	snap.labels = copyStringMap(a.labels)
	snap.pending = copyPendingPins(a.pendingPins)
	snap.limitText = a.limitWarn
	snap.limitLevel = a.limitLevel
	snap.identityMismatch = a.identityMismatch
	registry := a.registry
	myKey := a.myKey
	verifiedPins := map[string]verifiedPin{}
	for key, row := range a.verifiedPins {
		verifiedPins[key] = row
	}
	pinned := make([]string, 0, len(a.pinnedKeys))
	for key := range a.pinnedKeys {
		pinned = append(pinned, key)
	}
	a.mu.Unlock()

	snap.ownKey = a.peerKey()

	if registry != nil {
		if focused, ok := registry.Focused(); ok && focused != nil {
			snap.focused = true
			snap.focusedPeer = focused.Peer()
			snap.focusedLines = copyStringSlice(focused.Lines())
		}
		for _, line := range registry.StatusLines() {
			snap.statusLines = append(snap.statusLines, displayStatusFromSnapshot(line, snap.labels, myKey))
			fields := strings.Fields(line)
			peerIdx := 1
			if len(fields) > 0 && fields[0] == "*" {
				peerIdx = 2
			}
			if len(fields) <= peerIdx {
				continue
			}
			peer := fields[peerIdx]
			if id := registry.IDForPeer(peer); id != "" {
				snap.liveIDs[peer] = id
			}
			if len(fields) > peerIdx+1 && fields[peerIdx+1] == "resume" {
				snap.liveResume[peer] = true
			}
		}
		if snap.focused && snap.focusedPeer != "" {
			if id := registry.IDForPeer(snap.focusedPeer); id != "" {
				snap.liveIDs[snap.focusedPeer] = id
			}
		}
	}

	a.offlineMu.Lock()
	for peer, sess := range a.offline {
		if sess == nil || peer == "" {
			continue
		}
		snap.offlinePeers[peer] = true
		if validSessionMode(sess.mode) {
			snap.sessionModes[peer] = sess.mode
		}
	}
	a.offlineMu.Unlock()

	keys := map[string]struct{}{}
	for _, key := range pinned {
		keys[key] = struct{}{}
	}
	for key := range snap.liveIDs {
		keys[key] = struct{}{}
	}
	for key := range snap.offlinePeers {
		keys[key] = struct{}{}
	}
	snap.channels = a.captureChannels()
	for _, ch := range snap.channels {
		for _, key := range ch.members {
			keys[key] = struct{}{}
		}
	}
	if a.identity != nil {
		for key := range keys {
			snap.verified[key] = verifiedFromPins(a.identity.PublicKey().Bytes(), key, verifiedPins)
		}
	}
	return snap
}

func verifiedFromPins(self []byte, key string, pins map[string]verifiedPin) bool {
	row, ok := pins[key]
	if !ok || strings.TrimSpace(row.SafetyNumber) == "" {
		return false
	}
	peer, err := session.ParsePublic(key)
	if err != nil {
		return false
	}
	fp, err := session.SafetyNumber(self, peer.Bytes())
	if err != nil {
		return false
	}
	return row.SafetyNumber == fp.Display
}

func (a *app) captureChannels() []channelSnap {
	if a == nil || a.sessionID == nil {
		return nil
	}
	file, err := a.loadChannelFile()
	if err != nil {
		return nil
	}
	ids := make([]string, 0, len(file.Channels))
	for id := range file.Channels {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]channelSnap, 0, len(ids))
	for _, id := range ids {
		stored := file.Channels[id]
		ch := channelSnap{id: id, label: stored.Label}
		loaded, err := loadChannel(a.sessionID, stored)
		if err == nil {
			raw := loaded.Members()
			members := make([]string, 0, len(raw))
			for _, member := range raw {
				key := sessionPublicText(member)
				if key != "" {
					members = append(members, key)
				}
			}
			sort.Strings(members)
			ch.members = members
			ch.membersOK = true
		}
		out = append(out, ch)
	}
	return out
}

func (s screen) applySnapshot(snap deskSnapshot) screen {
	s.snap = deskSnapshot{
		labels:           copyStringMap(snap.labels),
		liveIDs:          copyConvMap(snap.liveIDs),
		liveResume:       copyBoolMap(snap.liveResume),
		focused:          snap.focused,
		focusedPeer:      snap.focusedPeer,
		focusedLines:     copyStringSlice(snap.focusedLines),
		statusLines:      copyStringSlice(snap.statusLines),
		limitText:        snap.limitText,
		limitLevel:       snap.limitLevel,
		pending:          append([]pendingPin(nil), snap.pending...),
		sessionModes:     copyStringMap(snap.sessionModes),
		offlinePeers:     copyBoolMap(snap.offlinePeers),
		verified:         copyBoolMap(snap.verified),
		ownKey:           snap.ownKey,
		channels:         copyChannels(snap.channels),
		identityMismatch: snap.identityMismatch,
	}
	s.limitText = snap.limitText
	s.limitLevel = snap.limitLevel
	if s.openChannel != "" {
		if _, ok := s.channelByID(s.openChannel); !ok {
			s.openChannel = ""
		}
	}
	if s.sel >= s.listLen() {
		s.sel = s.listLen() - 1
	}
	if s.sel < 0 {
		s.sel = 0
	}
	return s.stick()
}

func (s screen) refreshSnapshot() screen {
	if s.app == nil {
		return s
	}
	return s.applySnapshot(s.app.captureDeskSnapshot())
}

func (s screen) listLen() int {
	return len(s.rows) + len(s.snap.channels)
}
