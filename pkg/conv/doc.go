// Package conv is the client conversation loop.
//
// A [Registry] keeps live conversations. A [Gate] admits handshake and resume
// frames. [Node] orchestrates a connect attempt over an injected
// [transport.Transport] dialer. A [Group] fans a line out over those existing
// 1:1 conversations and authenticates membership changes with ed25519.
// Peer identifiers are unpadded base64url X25519 identity public keys.
//
// This is a pre-release internal API. It is not yet tagged or released as a
// public module.
package conv
