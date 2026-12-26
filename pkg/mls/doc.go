// Package mls is the shared-channel MLS core for Surface.
//
// Channels use RFC 9420 cipher suite MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.
// Leaf credentials bind to the S01/S09 X25519 identity public key, and the MLS
// signature key is the S09 Ed25519 identity signing key.
//
// Group channels let every member post. Broadcast channels accept application
// messages only from designated publishers. Role changes travel in MLS
// GroupContext extensions so a demotion takes effect on the next commit.
//
// The Delivery Service stores MLS handshake and application blobs. It never
// decrypts application plaintext.
//
// This is a pre-release internal API. It is not yet tagged or released as a
// public module. The MLS implementation is unaudited until an external audit
// is funded.
package mls
