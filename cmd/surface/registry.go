package main

import (
	"context"
	"time"

	"github.com/Aryagorjipour/surface/pkg/conv"
)

type (
	// ConvID is a conversation identifier.
	ConvID = conv.ConvID
	// Registry keeps live conversations.
	Registry = conv.Registry
	// Conversation is one live direct chat.
	Conversation = conv.Conversation
	// AttachReq is the input to Registry.Attach.
	AttachReq = conv.AttachReq
	// ConvEvent is one conversation event.
	ConvEvent = conv.ConvEvent
	// EvKind is a conversation event kind.
	EvKind = conv.EvKind
)

const (
	// EvPeerLine is a displayed peer line.
	EvPeerLine = conv.EvPeerLine
	// EvSelfLine is a local line that was sent or queued.
	EvSelfLine = conv.EvSelfLine
	// EvBroke is a carrier drop that armed resume.
	EvBroke = conv.EvBroke
	// EvEnded is a finished conversation.
	EvEnded = conv.EvEnded
	// EvResumed is a successful resume.
	EvResumed = conv.EvResumed
)

var (
	// ErrAtCapacity is returned when Attach would exceed the conversation ceiling.
	ErrAtCapacity = conv.ErrAtCapacity
	// ErrAlreadyAttached is returned when Attach is called for a live id.
	ErrAlreadyAttached = conv.ErrAlreadyAttached
	// ErrUnknownConv is returned when the conversation id is not live.
	ErrUnknownConv = conv.ErrUnknownConv
)

// NewRegistry returns a conversation registry.
func NewRegistry(parent context.Context, maxChats int, resumeWindow time.Duration) *Registry {
	return conv.NewRegistry(parent, maxChats, resumeWindow)
}
