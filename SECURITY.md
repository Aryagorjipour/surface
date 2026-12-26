# Security

Report an undisclosed flaw only through GitHub private vulnerability
reporting for this repository:

https://github.com/Aryagorjipour/surface/security/advisories/new

A GitHub account is required. An undisclosed flaw must not be filed as a
public issue. A person who has no GitHub account still must not open a
public issue for an undisclosed flaw.

A flaw that is already public may be filed as a public issue.

A useful report includes what is affected, how to reproduce it, and the
impact.

This path is not for conduct reports. Conduct reports are described in
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Supported release

v0.5.0 is the supported release. v0.5.0 is licensed under GNU AGPL-3.0. v0.4.0 and earlier are older tags. Run a matching v0.5.0 connector and v0.5.0 `surface` together.

No external third-party cryptographic audit has been performed. Internal reviews are [docs/reviews/s09-crypto-review.md](docs/reviews/s09-crypto-review.md), [docs/reviews/s10-pq-review.md](docs/reviews/s10-pq-review.md), [docs/reviews/s10-pq-measurements.md](docs/reviews/s10-pq-measurements.md), and [docs/reviews/s07-mls-review.md](docs/reviews/s07-mls-review.md). The MLS implementation is unaudited until an external audit is funded.

## In scope

A flaw report can cover these parts of Surface:

- the `connector` program
- the `surface` program
- the `relay` program
- session sealing
- mailbox sealing
- X3DH, Double Ratchet, and hybrid PQXDH session start
- MLS shared-channel sealing and the Delivery Service
- connector-to-connector federation request signing
- the release binaries and `SHA256SUMS`

## Out of scope

A Surface flaw report does not cover the operator's Redis, host, secret files, or a relay process the operator runs.

A TURN relay the operator runs can see packet sizes and timing, plus TURN REST usernames that include the identity public key. Relayed application payloads are sealed ICE frames. Request ids, local display names, and chat text do not appear in those payloads. Byte accounting stores counts only. The relay holds zero chat plaintext. [DATA.md](DATA.md) lists the bytes on that path.

## Join token and session tokens

The optional connector join token is not per-user authentication. User actions require a per-identity session token from `POST /auth/challenge` and `POST /auth/verify`. The client sends that token in `X-Surface-Session`. Peers are the unpadded base64url X25519 public key. `surface` pins a peer key on first use. A changed key stays refused until `trust`. A key change also clears any stored safety-number verification and prints a key-change warning. [DATA.md](DATA.md) lists the fields those calls return.

The connector speaks cleartext unless `--tls-cert` and `--tls-key` are both set. A non-loopback listen, including `0.0.0.0`, without those flags is refused unless `--insecure` or `SURFACE_INSECURE` is set. When both TLS flags are unset, register and lookup send peer keys, addresses, identities, the session token, and any join token in cleartext.

## Session cryptography (S09)

Live chats still use the wire-v2 session codec. S09 adds a separate X3DH + Double Ratchet path for asynchronous session start. The connector stores published prekey bundles and pops at most one unused one-time prekey per fetch. `surface` can show a safety number, persist a local verified flag, and clear that flag when a pinned identity key changes. Commands are `safety`, `verify`, `unverify`, and `start`.

`pkg/session`, `pkg/conv`, `pkg/mls`, and `pkg/connectorclient` are public `v0.x` Go core packages. Those `v0.x` APIs may still evolve before `v1.0`.

### Header encryption (R4)

Double Ratchet headers carry the sender ratchet public key `DH`, the previous sending-chain length `PN`, and the message number `N`. Those fields are authenticated as AEAD additional data together with `IK_A || IK_B`. They travel on the already-encrypted direct session or mailbox path.

Separate Double Ratchet header encryption is deferred. An observer of a decrypted transport frame can still see `DH`, `PN`, and `N`. That observer does not see message plaintext. Header encryption would hide session linkage and intra-session ordering from a party that can already read transport frames; that is out of scope for S09.

### Properties this implementation aims at

- Asynchronous X3DH with signed prekeys and single-use one-time prekeys.
- Forward secrecy from symmetric sending and receiving chains: a later chain key does not recover earlier message keys.
- Post-compromise security from the DH ratchet: a leaked chain key or snapshot does not decrypt messages after a later DH ratchet step.
- Bounded out-of-order delivery. A gap larger than `MaxSkip` returns `ErrMaxSkipExceeded` and leaves the ratchet usable. The default `MaxSkip` is 256.
- Symmetric safety numbers over the two 32-byte X25519 identity public keys.

### Properties this implementation does not claim

- Sealed sender is out of scope. Chat does not traverse the connector, and S09 does not hide sender identity from the peer or from a party that already sees the direct path.
- An external cryptographic audit is still pending.

X3DH uses HKDF-SHA256 with the `0xFF*32` prefix, salt of 32 zero bytes, and info `surface-x3dh-v1` (or `surface-x3dh-v1-pq` when the S09 optional PQ slot is filled). Signed prekeys are Ed25519 signatures over `surface-spk-v1 || IdentityKey || IdentitySignKey || SignedPreKeyID || SignedPreKey`, which binds the signing key to the X25519 identity. Safety numbers iterate SHA-256 5200 times and display 60 decimal digits.

## Post-quantum key agreement (S10)

S10 adds hybrid post-quantum key agreement. The connector, the connector client, and `surface` default to hybrid PQXDH (`X25519 + ML-KEM-1024`) using the Go standard library. Classic fallback is explicit opt-in and prints a visible warning.

### What S10 protects against

- **Harvest-now-decrypt-later on initial session establishment.** Hybrid initiate and respond combine X25519 (`DH1`..`DH4`) with an ML-KEM-1024 shared secret. HKDF-SHA256 uses info `surface-pqxdh-v1`. The Double Ratchet associated data binds `PQPreKeyID || PQCiphertext`. Changing either the X25519 secret or the ML-KEM secret changes the session key. A later quantum break of X25519 alone does not recover a recorded hybrid handshake.
- **Harvest-now-decrypt-later on hybrid HPKE mailbox blobs.** Hybrid mailbox seal nests ML-KEM-1024 HPKE inside X25519 HPKE (`HKDF-SHA256` + `AES-256-GCM`) through `crypto/hpke`. Opening requires both private keys. HPKE `info` binds `surface-mailbox-hpke-v1` and both recipient public keys. `surface` uses AAD `surface-offline-hpke-v1` on that wrap.

### Negotiation

- Default PQXDH requires a valid signed ML-KEM-1024 prekey. A classic-only bundle returns `ErrPQRequired`. `surface` prints that post-quantum prekeys are required.
- Classic fallback is explicit: `SURFACE_ALLOW_CLASSIC_FALLBACK` set to `1`, `true`, or `t`. The result then sets a downgrade flag and a non-empty warning so a caller can show it. Initiate warns that the peer has no signed ML-KEM-1024 prekey. Respond warns that the inbound initial message has no ML-KEM-1024 ciphertext.
- A bad PQ prekey signature returns `ErrInvalidPQPreKeySignature`. A malformed ML-KEM-1024 encapsulation key returns `ErrInvalidPQPreKey`. Connector upload of those bundles returns `400 Bad Request`.
- Signed PQ prekeys are Ed25519 signatures over `surface-pqpk-v1 || IdentityKey || IdentitySignKey || PQPreKeyID || PQPreKey`.
- Mailbox envelopes stay version 1 for classic initial messages. Hybrid initial messages use envelope version 2 and carry `PQPreKeyID` plus the 1568-byte ML-KEM ciphertext. The ML-KEM shared secret is never serialized.
- When the peer bundle carries an ML-KEM-1024 key, `surface` wraps the offline mailbox line with hybrid HPKE to the peer mailbox X25519 key plus that PQ prekey.

### What S10 does not cover

- Post-quantum identity signatures. Prekeys and identity authentication stay Ed25519.
- Post-quantum group messaging. Pairwise groups fan out over existing 1:1 sessions. They are not a separate PQ group protocol.
- A post-quantum Double Ratchet. After the hybrid handshake, the existing classic Double Ratchet continues.
- An external cryptographic audit, which is still pending.

Measured bundle sizes and handshake latency are in [docs/reviews/s10-pq-measurements.md](docs/reviews/s10-pq-measurements.md).

## Shared MLS channels (S07)

S07 adds shared MLS group chats and one-way broadcast channels. The MLS core is `pkg/mls` on RFC 9420 suite 1. The library is `github.com/thomas-vilte/mls-go`. The internal review is [docs/reviews/s07-mls-review.md](docs/reviews/s07-mls-review.md). `mls-go` is unaudited. Passing RFC 9420 vectors is not a substitute for an external audit.

The connector Delivery Service stays off unless `--channels` or `SURFACE_CHANNELS` is set. `/ds/` stores MLS KeyPackages, public membership metadata, handshake blobs, and application ciphertext. The connector inspects public MLS headers and public Commit proposals. It does not decrypt application plaintext. Broadcast uploads are gated to designated publishers. 1:1 chat never uses MLS. [DATA.md](DATA.md) lists the stored fields.

## Connector federation (S12)

S12 adds connector-to-connector federation between self-hosted networks. Federation stays off unless `--federation` or `SURFACE_FEDERATION` is set. Each federating connector holds a long-term Ed25519 key and signs `/fed/v1/` requests. The signature covers the version, method, path, timestamp, and body SHA-256. A timestamp outside ±60 seconds is rejected.

`SURFACE_FEDERATION_ALLOW` lists allowed origins and optional `origin=pubkey` pins. `SURFACE_FEDERATION_BLOCK` lists blocked origins. A blocked origin is refused even when it also appears on the allow list. An empty allow list admits any origin that is not blocked.

`surface` treats a remote connector as untrusted for identity. The pubkey in `<pubkey>@<connector-url>` is the identity that is pinned. A lookup whose returned identity key differs is refused. Chat stays end-to-end encrypted on the direct path.
