# S09 cryptographic review

Internal review of the S09 asynchronous session work. This is not an
external audit.

## Scope reviewed

- `pkg/session` X3DH (`x3dh.go`), Double Ratchet (`ratchet.go`), safety
  numbers (`safety.go`), and mailbox envelopes (`wire.go`)
- `internal/connector` prekey-bundle publish and atomic one-time prekey
  fetch (`prekeys.go`, `prekeys_redis.go`)
- `pkg/connectorclient` `PublishPreKeyBundle` and `FetchPreKeyBundle`
- `pkg/mailboxclient` session-line wrapping for offline envelopes
- `cmd/surface` safety-number display, local verified-state persistence,
  and key-change handling

## Verified properties

- Asynchronous X3DH can start while the responder is offline. Alice
  fetches Bob's published bundle, deposits the initial message and
  follow-up Double Ratchet messages in the mailbox, and Bob runs
  `RespondX3DH` when he returns.
- Connector fetch pops at most one unused one-time prekey. Concurrent
  fetches never receive the same one-time prekey id. A consumed id is
  not restored by a later upload.
- If no one-time prekeys remain, fetch still returns the signed-prekey
  bundle so offline start does not deadlock.
- Upload rejects an `IdentityKey` that does not match the authenticated
  S01 session (`403`) and rejects a bundle whose signed-prekey signature
  does not verify (`400`).
- `FetchPreKeyBundle` checks that the returned `IdentityKey` equals the
  requested peer key, which blocks connector substitution of another
  identity.
- A failed initial decrypt leaves the responder one-time prekey unused.
- Double Ratchet post-compromise security holds after a later DH ratchet
  step. A leaked chain key or snapshot does not open messages after that
  step.
- A counter gap larger than `MaxSkip` returns `ErrMaxSkipExceeded` and
  leaves the ratchet usable.
- Decrypt clones ratchet state and commits only after a successful open.
- Safety numbers are symmetric over the two 32-byte X25519 identity
  public keys. `surface` stores a verified safety number and timestamp
  next to the S02 pin, and a later identity-key change clears that
  verified state and prints a key-change warning.
- The optional PQ shared secret stays local. It is not serialized onto
  the X3DH initial message or the mailbox envelope. An opaque
  `PQCiphertext` may travel with the initial message for S10.

## Known non-goals and deferred items

- Separate Double Ratchet header encryption is deferred (R4). Headers
  travel as authenticated additional data on the already-encrypted
  direct session or mailbox path.
- Sealed sender is out of scope (R6).
- ML-KEM post-quantum integration is S10. S09 keeps the local PQ slot
  and a distinct HKDF info string so that work can land without changing
  domain separation.
- An external third-party audit is still required before any external
  "Signal-level" marketing claim.
- Public `pkg/` library release remains gated on the S11 license change
  (R8). This review does not publish a library tag.
