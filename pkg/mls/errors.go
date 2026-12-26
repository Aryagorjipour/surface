package mls

import "errors"

var (
	// ErrInvalid is returned when a channel argument is malformed.
	ErrInvalid = errors.New("invalid mls channel")
	// ErrNotAdmin is returned when a non-admin tries to change membership or roles.
	ErrNotAdmin = errors.New("mls channel admin required")
	// ErrNotPublisher is returned when a broadcast application message is not from a publisher.
	ErrNotPublisher = errors.New("mls broadcast publisher required")
	// ErrRemoved is returned when a removed member tries to use the channel.
	ErrRemoved = errors.New("mls member removed")
	// ErrPlaintext is returned when a blob is not an MLS ciphertext or handshake message.
	ErrPlaintext = errors.New("mls blob is not ciphertext")
	// ErrOwnMessage is returned when Receive is given a ciphertext this member sent.
	ErrOwnMessage = errors.New("mls own message")
)
