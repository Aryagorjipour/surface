package main

import "strings"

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
	return out
}

type deskSnapshot struct {
	labels       map[string]string
	liveIDs      map[string]ConvID
	focused      bool
	focusedPeer  string
	focusedLines []string
	statusLines  []string
	limitText    string
	limitLevel   toastLevel
	pending      []pendingPin
	sessionModes map[string]string
}

type snapshotMsg deskSnapshot

func (a *app) captureDeskSnapshot() deskSnapshot {
	snap := deskSnapshot{
		labels:       map[string]string{},
		liveIDs:      map[string]ConvID{},
		sessionModes: map[string]string{},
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
	registry := a.registry
	myKey := a.myKey
	a.mu.Unlock()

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
		if validSessionMode(sess.mode) {
			snap.sessionModes[peer] = sess.mode
		}
	}
	a.offlineMu.Unlock()
	return snap
}

func (s screen) applySnapshot(snap deskSnapshot) screen {
	s.snap = deskSnapshot{
		labels:       copyStringMap(snap.labels),
		liveIDs:      copyConvMap(snap.liveIDs),
		focused:      snap.focused,
		focusedPeer:  snap.focusedPeer,
		focusedLines: copyStringSlice(snap.focusedLines),
		statusLines:  copyStringSlice(snap.statusLines),
		limitText:    snap.limitText,
		limitLevel:   snap.limitLevel,
		pending:      append([]pendingPin(nil), snap.pending...),
		sessionModes: copyStringMap(snap.sessionModes),
	}
	s.limitText = snap.limitText
	s.limitLevel = snap.limitLevel
	return s.stick()
}

func (s screen) refreshSnapshot() screen {
	if s.app == nil {
		return s
	}
	return s.applySnapshot(s.app.captureDeskSnapshot())
}
