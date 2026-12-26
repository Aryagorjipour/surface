# S10 hybrid post-quantum review

Internal review of the S10 hybrid PQXDH and hybrid HPKE mailbox work.
This is not an external audit.

## Scope reviewed

- `pkg/session` hybrid PQXDH (`pqxdh.go`), versioned envelopes (`wire.go`),
  hybrid HPKE mailbox seal (`hpke_mailbox.go`), and prekey persistence
  (`store.go`)
- `internal/connector` prekey-bundle publish and fetch, including optional
  `pq_prekey_id`, `pq_prekey`, and `pq_prekey_sig` on the memory and Redis
  stores
- `pkg/connectorclient` `PublishPreKeyBundle` and `FetchPreKeyBundle`
- `pkg/mailboxclient` line and blob size limits for hybrid envelopes
- `cmd/surface` PQ prekey generation, default hybrid offline start, explicit
  classic fallback, and hybrid HPKE wrapping of offline mailbox payloads

Measurements for bundle size, envelope size, and handshake latency are in
[s10-pq-measurements.md](s10-pq-measurements.md).

## Verified properties

- Default `InitiatePQXDH` / `RespondPQXDH` require a signed ML-KEM-1024
  prekey. A classic-only bundle or initial message returns `ErrPQRequired`.
- Classic fallback is explicit (`AllowClassicFallback` /
  `SURFACE_ALLOW_CLASSIC_FALLBACK=1`) and produces a visible warning.
  Initiate warns that the peer has no signed ML-KEM-1024 prekey. Respond
  warns that the inbound initial message has no ML-KEM-1024 ciphertext.
- Connector upload verifies `VerifyBundle`, including `PQPreKeySig` and
  ML-KEM-1024 encapsulation-key validity when PQ fields are present.
  Partial, malformed, or bad-signature PQ bundles return `400`. Classic
  S09 bundles without PQ fields stay accepted.
- `FetchPreKeyBundle` still rejects `IdentityKey != targetPubKey`.
- A failed hybrid decrypt, including a tampered ML-KEM ciphertext, leaves
  the responder one-time prekey unused. `surface` keeps the pre-decrypt
  `inspectPeerPin` path read-only; pins and verified-state change only
  after `RespondPQXDH` authenticates the message.
- Hybrid HPKE mailbox open requires both the X25519 private key and the
  ML-KEM-1024 private key. Tampering the outer or inner encapsulated key
  fails the open.
- Mailbox line and blob caps stay strictly bounded at 16 KiB of plaintext
  line, which is large enough for a v2 hybrid envelope and a hybrid HPKE
  blob and still small enough to refuse oversized drops.
- An S09 `store.json` without PQ fields loads, generates a signed
  ML-KEM-1024 prekey, and keeps existing pins and sessions.
- Changing either the X25519 shared secret or the ML-KEM shared secret
  changes the PQXDH session key. The ML-KEM shared secret is never
  serialized.

## Known non-goals and deferred items

- Post-quantum identity signatures. Prekeys and identity authentication
  stay Ed25519.
- Post-quantum MLS. Group messaging is not part of this change.
- A post-quantum Double Ratchet / SPQR. After the hybrid handshake, the
  existing classic Double Ratchet continues.
- An external third-party audit is still required before any external
  "Signal-level" marketing claim.
