package main

import (
	"time"

	"github.com/Aryagorjipour/surface/pkg/conv"
	"github.com/Aryagorjipour/surface/pkg/session"
)

const (
	phraseRelayStopped = conv.PhraseRelayStopped
	phraseNoRelay      = conv.PhraseNoRelay
)

func connectedPrompt(dialer bool) string {
	return conv.ConnectedPrompt(dialer)
}

func (a *app) attempt(dialer bool, addr, id, caller, target string, proof session.HandshakeKey) error {
	a.initRegistry()
	if err := a.ensureIdentity(); err != nil {
		return err
	}
	a.syncNode()
	return a.node.Attempt(dialer, addr, id, caller, target, proof)
}

func (a *app) loadAttemptBudget() time.Duration {
	if a != nil && a.attemptBudget > 0 {
		return a.attemptBudget
	}
	return conv.DefaultAttemptBudget
}

func (a *app) loadDialTimeout() time.Duration {
	if a != nil && a.dialTimeout > 0 {
		return a.dialTimeout
	}
	return conv.DefaultDialTimeout
}

func (a *app) loadAcceptPoll() time.Duration {
	if a != nil && a.acceptPoll > 0 {
		return a.acceptPoll
	}
	return conv.DefaultAcceptPoll
}

func (a *app) setTimings(budget, dial, poll time.Duration) {
	if a == nil {
		return
	}
	a.attemptBudget = budget
	a.dialTimeout = dial
	a.acceptPoll = poll
	if a.node != nil {
		a.node.SetTimings(budget, dial, poll)
	}
}
