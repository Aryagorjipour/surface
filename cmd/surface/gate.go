package main

import (
	"sort"
)

func (a *app) pendingSnapshot() []pendingPin {
	if a == nil {
		return nil
	}
	_ = a.ensurePins()
	a.mu.Lock()
	defer a.mu.Unlock()
	return copyPendingPins(a.pendingPins)
}

func (a *app) pendingForPeer(key string) (pendingPin, bool) {
	if a == nil || key == "" {
		return pendingPin{}, false
	}
	return pendingForKey(a.pendingSnapshot(), key)
}

func (a *app) sendBlockedForPeer(key string) bool {
	_, ok := a.pendingForPeer(key)
	return ok
}

func (a *app) pendingForLeave(ref string) (bool, pendingPin) {
	if a == nil || ref == "" {
		return false, pendingPin{}
	}
	if pending, ok := a.pendingForPeer(ref); ok {
		return true, pending
	}
	key := a.resolvePeer(ref)
	if pending, ok := a.pendingForPeer(key); ok {
		return true, pending
	}
	return false, pendingPin{}
}

func (a *app) dropQueuedSendsForPending() {
	if a == nil || a.registry == nil {
		return
	}
	for _, pending := range a.pendingSnapshot() {
		a.dropQueuedSendsFor(pending.oldKey)
		if pending.ref != pending.oldKey {
			a.dropQueuedSendsFor(pending.ref)
		}
	}
}

func (a *app) dropQueuedSendsFor(peer string) {
	if a == nil || a.registry == nil || peer == "" {
		return
	}
	if c := a.registry.ForPeer(peer); c != nil {
		c.DropQueued()
	}
}

func (a *app) dropQueuedSendsIfBlocked(id ConvID) {
	if a == nil || a.registry == nil {
		return
	}
	peer := a.registry.PeerOf(id)
	if a.sendBlockedForPeer(peer) {
		a.dropQueuedSendsFor(peer)
	}
}

func (a *app) channelMembers(id string) ([]string, bool) {
	if a == nil || id == "" || a.sessionID == nil {
		return nil, false
	}
	file, err := a.loadChannelFile()
	if err != nil {
		return nil, false
	}
	stored, ok := file.Channels[id]
	if !ok {
		return nil, false
	}
	ch, err := loadChannel(a.sessionID, stored)
	if err != nil {
		return nil, false
	}
	raw := ch.Members()
	out := make([]string, 0, len(raw))
	for _, member := range raw {
		key := sessionPublicText(member)
		if key == "" {
			continue
		}
		out = append(out, key)
	}
	sort.Strings(out)
	return out, true
}

func (a *app) pendingForChannel(id string) []pendingPin {
	members, ok := a.channelMembers(id)
	if !ok {
		if len(a.pendingSnapshot()) > 0 {
			return a.pendingSnapshot()
		}
		return nil
	}
	return pendingForMembers(a.pendingSnapshot(), members, a.peerKey())
}

func (a *app) refuseBlockedSend(names []string) error {
	text := sendBlockedToast(names, detectASCII())
	if a != nil && a.deskCh != nil {
		a.note(note{kind: noteToast, level: toastError, text: text})
		return errKeyChanged
	}
	if a != nil {
		a.println(errKeyChanged.Error())
	}
	return errKeyChanged
}

func (s screen) activePending() []pendingPin {
	if s.openChannel != "" {
		ch, ok := s.channelByID(s.openChannel)
		if !ok || !ch.membersOK {
			if len(s.snap.pending) > 0 {
				return append([]pendingPin(nil), s.snap.pending...)
			}
			return nil
		}
		return pendingForMembers(s.snap.pending, ch.members, s.snap.ownKey)
	}
	if s.snap.focused && s.snap.focusedPeer != "" {
		if p, ok := pendingForKey(s.snap.pending, s.snap.focusedPeer); ok {
			return []pendingPin{p}
		}
	}
	return nil
}

func (s screen) channelByID(id string) (channelSnap, bool) {
	for _, ch := range s.snap.channels {
		if ch.id == id {
			return ch, true
		}
	}
	return channelSnap{}, false
}

func composeIsCommand(line string) bool {
	if _, ok := parseChatCommand(line); ok {
		return true
	}
	_, _, lobby := parseLobbyVerb(line)
	if lobby {
		return true
	}
	_, _, mailbox := parseMailboxVerb(line)
	return mailbox
}

func (s screen) composeSendBlocked(line string) bool {
	if composeIsCommand(line) {
		return false
	}
	if s.openChannel != "" {
		return len(s.activePending()) > 0
	}
	if s.phase == phaseChat {
		return len(s.activePending()) > 0
	}
	return false
}

func blockedNamesFromScreen(s screen) []string {
	return blockedDisplayNames(s.snap, s.activePending())
}
