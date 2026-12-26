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

v0.3.0 is the supported release. v0.2.0, v0.1.1, and v0.1.0 are older tags. v0.2.0 clients do not interoperate with v0.3.0.

## In scope

A flaw report can cover these parts of Surface:

- the `connector` program
- the `surface` program
- session sealing
- mailbox sealing
- the release binaries and `SHA256SUMS`

## Out of scope

A Surface flaw report does not cover the operator's Redis, host, secret files, or a relay process the operator runs.

A TURN relay the operator runs can see packet sizes and timing, plus TURN REST usernames that include the identity public key. Relayed application payloads are sealed ICE frames. Request ids, local display names, and chat text do not appear in those payloads. Byte accounting stores counts only. [DATA.md](DATA.md) lists the bytes on that path.

## Join token and session tokens

The optional connector join token is not per-user authentication. User actions require a per-identity session token from `POST /auth/challenge` and `POST /auth/verify`. The client sends that token in `X-Surface-Session`. Peers are the unpadded base64url X25519 public key. `surface` pins a peer key on first use. A changed key stays refused until `trust`. [DATA.md](DATA.md) lists the fields those calls return.

The connector speaks cleartext unless `--tls-cert` and `--tls-key` are both set. A non-loopback listen, including `0.0.0.0`, without those flags is refused unless `--insecure` or `SURFACE_INSECURE` is set. When both TLS flags are unset, register and lookup send peer keys, addresses, identities, the session token, and any join token in cleartext.

## Session cryptography (S09)

Live chats still use the wire-v2 `pkg/session.Session` codec. S09 adds a separate X3DH + Double Ratchet API in `pkg/session` for asynchronous session start. The connector stores published prekey bundles and pops at most one unused one-time prekey per fetch. `surface` can show a safety number, persist a local verified flag, and clear that flag when a pinned identity key changes. The internal review is [docs/reviews/s09-crypto-review.md](docs/reviews/s09-crypto-review.md).

### Header encryption (R4)

Double Ratchet headers carry the sender ratchet public key `DH`, the previous sending-chain length `PN`, and the message number `N`. Those fields are authenticated as AEAD additional data together with `IK_A || IK_B`. They travel on the already-encrypted direct session or mailbox path.

Separate Double Ratchet header encryption is deferred. An observer of a decrypted transport frame can still see `DH`, `PN`, and `N`. That observer does not see message plaintext. Header encryption would hide session linkage and intra-session ordering from a party that can already read transport frames; that is out of scope for S09.

### Signal properties met

- Asynchronous X3DH with signed prekeys and single-use one-time prekeys.
- Forward secrecy from symmetric sending and receiving chains: a later chain key does not recover earlier message keys.
- Post-compromise security from the DH ratchet: a leaked chain key or snapshot does not decrypt messages after a later DH ratchet step.
- Bounded out-of-order delivery. A gap larger than `MaxSkip` returns `ErrMaxSkipExceeded` and leaves the ratchet usable.
- Symmetric safety numbers over the two 32-byte X25519 identity public keys.

### Signal properties not met

- Sealed sender is out of scope. Chat does not traverse the connector, and S09 does not hide sender identity from the peer or from a party that already sees the direct path.
- Post-quantum key agreement is S10. X3DH keeps a local optional PQ shared-secret slot (`OptionalPQSecret`) and an optional opaque `PQCiphertext` on the initial message. The shared secret is never serialized onto the wire. A distinct HKDF info string lets ML-KEM land without changing domain separation.
- An external cryptographic audit is still pending. Do not market this implementation as "Signal-level" until that audit is done.

X3DH uses HKDF-SHA256 with the Signal `0xFF*32` prefix, salt of 32 zero bytes, and info `surface-x3dh-v1` (or `surface-x3dh-v1-pq` when the PQ slot is filled). Signed prekeys are Ed25519 signatures over `surface-spk-v1 || IdentityKey || IdentitySignKey || SignedPreKeyID || SignedPreKey`, which binds the signing key to the X25519 identity. Safety numbers iterate SHA-256 5200 times and display 60 decimal digits.
