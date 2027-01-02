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

v0.7.3 is the supported release. v0.7.3 is licensed under GNU AGPL-3.0. v0.4.0 and earlier are older tags. Run a matching v0.7.3 connector and v0.7.3 `surface` together.

No external third-party cryptographic audit has been performed. Internal reviews are [docs/reviews/s09-crypto-review.md](docs/reviews/s09-crypto-review.md), [docs/reviews/s10-pq-review.md](docs/reviews/s10-pq-review.md), [docs/reviews/s10-pq-measurements.md](docs/reviews/s10-pq-measurements.md), and [docs/reviews/s07-mls-review.md](docs/reviews/s07-mls-review.md). The MLS implementation is unaudited until an external audit is funded.

## Per-path cryptographic assumptions

Hybrid post-quantum protection (`ML-KEM-1024`) applies only on the paths marked hybrid below. Every other listed path is classical: X25519, Ed25519, or both.

| Path | What runs today | Hybrid PQ (`ML-KEM-1024`) |
| --- | --- | --- |
| Async / offline `start` and mailbox | Default `start <key> <text>` runs hybrid PQXDH (`X25519 + ML-KEM-1024`). When the peer bundle carries an ML-KEM-1024 prekey, `surface` wraps the mailbox line with nested hybrid `crypto/hpke`. The outer mailbox seal stays classical X25519. Explicit classic fallback (`SURFACE_ALLOW_CLASSIC_FALLBACK`) uses classical X3DH and skips the hybrid wrap. | Yes, on the default start handshake and the hybrid mailbox wrap |
| Live 1:1 handshake | Default live chats offer hybrid `wire-v3` (`X25519 + ML-KEM-1024`). A completed hybrid handshake binds both shared secrets into the session keys. Resume keeps the same hybrid keys. Fallback to classical `wire-v2` happens only when the carrier closes or the attempt times out before any `wire-v3` reply arrives. A received `wire-v3` reply that fails is refused. After a peer identity completes `wire-v3` once, later `wire-v2` is refused. `--live-pq-only` refuses classical `wire-v2`. | Yes, on a completed `wire-v3` handshake. `wire-v2` fallback is classical |
| Pairwise small groups (`pkg/conv.Group`, at most 32) | Each line fans out over that member's existing live 1:1 conversation (`SendGroup`). Membership changes are Ed25519-signed. | Yes, when that live session completed `wire-v3`. Classical when the live session fell back to `wire-v2` |
| MLS shared group and broadcast channels | `pkg/mls` uses RFC 9420 suite 1, `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`. | No |
| Ongoing Double Ratchet after hybrid start | After hybrid PQXDH, the Double Ratchet continues with classical X25519 DH steps and symmetric chains. Mailbox wrapping is a separate layer: default `start` applies the hybrid HPKE wrap when the peer ML-KEM-1024 prekey is present. | Handshake secret only; the ratchet itself is classical |
| Identity and prekey signatures | Identity authentication, signed prekeys, signed ML-KEM-1024 prekeys, pairwise-group membership changes, MLS signatures, and federation request signatures use Ed25519. | No |

Default async start was inexpensive on the runner recorded in [docs/reviews/s10-pq-measurements.md](docs/reviews/s10-pq-measurements.md): a prekey bundle with one one-time prekey grows from `200 B` to `1,836 B`, and median handshake time moves from `1.56 ms` (`1,563,904 ns/op`) to `1.69 ms` (`1,689,926 ns/op`, `+0.13 ms`). Those figures cover the async PQXDH path.

Live 1:1 `wire-v3` and default offline PQXDH are the hybrid `ML-KEM-1024` paths. MLS suite 1 stays classical. Post-quantum MLS remains a separate tracking item in [docs/reviews/s15-pq-mls-tracking.md](docs/reviews/s15-pq-mls-tracking.md). Identity signatures and the Double Ratchet stay classical. Live `wire-v2` fallback stays classical. On first contact, an on-path close or timeout before any `wire-v3` reply is indistinguishable from an old peer, so default policy can fall back. The classical badge, the one-time notice, the known-v3 pin, and strict mode are the mitigations. Live handshake size and latency are in [docs/reviews/s15-wire-v3-bench.md](docs/reviews/s15-wire-v3-bench.md).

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

A TURN relay the operator runs can see packet sizes and timing, plus TURN REST usernames that include the identity public key. Relayed application payloads are sealed ICE frames. Request ids, local display names, and chat text do not appear in those payloads. Byte accounting stores counts only. The relay holds zero chat plaintext. By default the relay refuses `CreatePermission` and `ChannelBind` to loopback, unspecified, link-local, private, CGNAT, multicast, and broadcast peer addresses, including IPv4-mapped forms of those ranges. `--allow-private-peers` or `SURFACE_RELAY_ALLOW_PRIVATE_PEERS` opts in for lab or LAN deployments. [DATA.md](DATA.md) lists the bytes on that path.

## Join token and session tokens

The optional connector join token is not per-user authentication. User actions require a per-identity session token from `POST /auth/challenge` and `POST /auth/verify`. The client sends that token in `X-Surface-Session`. A session token lasts 5 minutes. When an authenticated request arrives with a token past half its life, the connector mints a fresh token and returns it in `Surface-Session-Token` and `Surface-Session-Expires`. The previous token stays valid for 30 seconds so in-flight requests can finish, then it is refused. Rotated token ids stay in process memory until the original expiry. The book holds at most 16384 records and never drops a live record to make room. When the book is full, the connector keeps accepting the current token and does not return a new token header. That token lasts until its original expiry, then the client re-authenticates on HTTP 401. `pkg/connectorclient` and `pkg/mailboxclient` adopt a rotated token under the session mutex only when `Surface-Session-Expires` is strictly after the expiry already stored. A delayed response from before a rotation cannot replace a newer token with an older one. On HTTP 401 the connector client runs the challenge flow once and retries the request once, so a long-lived TUI session keeps working across rotation and expiry. Peers are the unpadded base64url X25519 public key. `surface` pins a peer key on first use. A changed key stays refused until `trust`. A key change also clears any stored safety-number verification and prints a key-change warning. The desk keeps that warning pinned, marks the peer `!`, and blocks message sends to the peer until `trust`. After `trust`, the new key is unverified until `verify`. Channel details list each other member's full key and verification state. [DATA.md](DATA.md) lists the fields those calls return.

The connector speaks cleartext unless `--tls-cert` and `--tls-key` are both set. A non-loopback listen, including `0.0.0.0`, without those flags is refused unless `--insecure` or `SURFACE_INSECURE` is set. When both TLS flags are unset, register and lookup send peer keys, addresses, identities, the session token, and any join token in cleartext.

The `surface` direct WebSocket listener closes a connection that does not finish request headers within 5 seconds. Idle HTTP connections close after 60 seconds. After a successful upgrade the chat connection is long-lived. An upgraded peer that does not complete the session handshake within 15 seconds is closed. That handshake budget applies only while waiting on the peer's frames. Every accepted and dialed WebSocket sends a ping every 30 seconds and closes the connection if the pong does not arrive within 10 seconds. Each WebSocket write has a 10 second budget. A live chat with no user messages stays open. Line-mode chat strips terminal escapes from inbound peer text before printing.

## Session cryptography (S09)

S09 adds a separate X3DH + Double Ratchet path for asynchronous session start. Live chats use the live session codec described under S15. The connector stores published prekey bundles and pops at most one unused one-time prekey per fetch. `surface` can show a safety number, persist a local verified flag, and clear that flag when a pinned identity key changes. Commands are `safety`, `verify`, `unverify`, and `start`.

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

S10 adds hybrid post-quantum key agreement for asynchronous session start. The connector, the connector client, and `surface` default to hybrid PQXDH (`X25519 + ML-KEM-1024`) on that offline path, using the Go standard library. Classic fallback is explicit opt-in and prints a visible warning. Live hybrid handshake is S15, below.

### What S10 protects against

- **Harvest-now-decrypt-later on hybrid PQXDH session establishment.** Hybrid initiate and respond combine X25519 (`DH1`..`DH4`) with an ML-KEM-1024 shared secret. HKDF-SHA256 uses info `surface-pqxdh-v1`. The Double Ratchet associated data binds `PQPreKeyID || PQCiphertext`. Changing either the X25519 secret or the ML-KEM secret changes the session key. A later quantum break of X25519 alone does not recover a recorded hybrid handshake.
- **Harvest-now-decrypt-later on hybrid HPKE mailbox blobs.** Hybrid mailbox seal nests ML-KEM-1024 HPKE inside X25519 HPKE (`HKDF-SHA256` + `AES-256-GCM`) through `crypto/hpke`. Opening requires both private keys. HPKE `info` binds `surface-mailbox-hpke-v1` and both recipient public keys. `surface` uses AAD `surface-offline-hpke-v1` on that wrap.

### Negotiation

- Default PQXDH requires a valid signed ML-KEM-1024 prekey. A classic-only bundle returns `ErrPQRequired`. `surface` prints that post-quantum prekeys are required.
- Classic fallback is explicit: `SURFACE_ALLOW_CLASSIC_FALLBACK` set to `1`, `true`, or `t`. The result then sets a downgrade flag and a non-empty warning so a caller can show it. Initiate warns that the peer has no signed ML-KEM-1024 prekey. Respond warns that the inbound initial message has no ML-KEM-1024 ciphertext.
- A bad PQ prekey signature returns `ErrInvalidPQPreKeySignature`. A malformed ML-KEM-1024 encapsulation key returns `ErrInvalidPQPreKey`. Connector upload of those bundles returns `400 Bad Request`.
- Signed PQ prekeys are Ed25519 signatures over `surface-pqpk-v1 || IdentityKey || IdentitySignKey || PQPreKeyID || PQPreKey`.
- Mailbox envelopes stay version 1 for classic initial messages. Hybrid initial messages use envelope version 2 and carry `PQPreKeyID` plus the 1568-byte ML-KEM ciphertext. The ML-KEM shared secret is never serialized.
- When the peer bundle carries an ML-KEM-1024 key, `surface` wraps the offline mailbox line with hybrid HPKE to the peer mailbox X25519 key plus that PQ prekey.

### What S10 does not cover

- Live session establishment. S10 left live 1:1 chats on classical X25519. S15 adds hybrid live `wire-v3`.
- Post-quantum identity signatures. Prekeys and identity authentication stay Ed25519.
- Post-quantum group messaging. Pairwise groups fan out over existing live 1:1 sessions. They are not a separate PQ group protocol. MLS shared channels stay on classical suite 1.
- A post-quantum Double Ratchet. After the hybrid handshake, the existing classic Double Ratchet continues.
- An external cryptographic audit, which is still pending.

Measured bundle sizes and handshake latency are in [docs/reviews/s10-pq-measurements.md](docs/reviews/s10-pq-measurements.md).

## Live hybrid handshake (S15)

S15 adds hybrid `X25519 + ML-KEM-1024` to the live 1:1 handshake. A v0.7.0 client offers `wire-v3` first. Design is in [docs/s15-wire-v3-rfc.md](docs/s15-wire-v3-rfc.md). Handshake sizes are in [docs/reviews/s15-wire-v3-bench.md](docs/reviews/s15-wire-v3-bench.md).

What stays classical: MLS suite 1 channels and groups, Ed25519 signatures, the Double Ratchet DH steps, and `wire-v2` fallback.

First-contact caveat: unmodified `wire-v2` frames have no authenticated downgrade sentinel. Default policy retries `wire-v2` only when the carrier closes or the attempt times out before any `wire-v3` reply. That retry is first-contact indistinguishable from a forced close or timeout. The desk shows `wire-v2 · classical X25519 · live` and a one-time notice. After a peer completes `wire-v3` once, `known_v3` refuses later `wire-v2`. `--live-pq-only` refuses the retry.

A resumed hybrid session keeps the hybrid badge. A resumed fallback session keeps the classical badge.

A live session keeps sealed frames only until the peer acknowledges them. Opened-frame hashes stay for duplicate detection inside `ReplayWindow` (1024 sequences). A replay at or below `highest-ReplayWindow` is refused. Resume reports the peer's highest displayed sequence, which acknowledges those frames, so retransmission covers only frames the peer has not displayed.

The connector rate limiter keeps request times in process memory. Idle source-host and identity-key entries leave the maps after the 60 second window. Each map holds at most 4096 ids. When a map is full, the oldest id that is not currently at or over its allowance is evicted and the new id is admitted. An evicted under-allowance id may return with a fresh counter. A throttled id never does: an id that is at or over its allowance stays limited until its window ends, and it is never evicted or refreshed. If every entry is at or over its allowance, the new id is refused. A full map of throttled ids therefore refuses new ids for at most the 60 second window. Making room requires 4096 other distinct ids, each of which already has its own full allowance, so the total extra requests are bounded by the number of admissions. The inbound `/fed/v1/` per-source map uses the same rule. IPv6 sources share one bucket per `/64`. IPv4-mapped addresses use the IPv4 bucket.

## Shared MLS channels (S07)

S07 adds shared MLS group chats and one-way broadcast channels. The MLS core is `pkg/mls` on RFC 9420 suite 1 (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`), which is classical end-to-end. The library is `github.com/thomas-vilte/mls-go`. The internal review is [docs/reviews/s07-mls-review.md](docs/reviews/s07-mls-review.md). `mls-go` is unaudited. Passing RFC 9420 vectors is not a substitute for an external audit.

The connector Delivery Service stays off unless `--channels` or `SURFACE_CHANNELS` is set. `/ds/` stores MLS KeyPackages, public membership metadata, handshake blobs, and application ciphertext. The connector inspects public MLS headers and public Commit proposals. It does not decrypt application plaintext. Broadcast uploads are gated to designated publishers. 1:1 chat never uses MLS. [DATA.md](DATA.md) lists the stored fields.

## Connector federation (S12)

S12 adds connector-to-connector federation between self-hosted networks. Federation stays off unless `--federation` or `SURFACE_FEDERATION` is set. Each federating connector holds a long-term Ed25519 key and signs `/fed/v1/` requests. The signature covers the version, method, path, timestamp, and body SHA-256. A timestamp outside ±60 seconds is rejected.

`SURFACE_FEDERATION_ALLOW` lists allowed origins and optional `origin=pubkey` pins. `SURFACE_FEDERATION_BLOCK` lists blocked origins. A blocked origin is refused even when it also appears on the allow list. An empty allow list admits any origin that is not blocked. The connector enforces those lists on inbound `/fed/v1/` requests and on outbound lookup, prekey, connect, and ICE calls. A refused origin returns 403 and is not contacted. Origins must be `http` or `https` with no userinfo. Allow-list and block-list checks compare a canonical scheme and host:port. Federation HTTP clients do not follow redirects. A 3xx response is a 502 failure.

Outbound federation dials refuse loopback, unspecified, `0.0.0.0/8`, link-local including `169.254.169.254`, RFC1918, CGNAT `100.64.0.0/10`, and other special-use addresses. IPv6 addresses with an embedded IPv4 address are judged by that IPv4 address. The connector checks the resolved IP at connect time, so a hostname that later resolves to a refused address is not contacted. Federation ignores `HTTP_PROXY`, `HTTPS_PROXY`, and other proxy environment variables, so the dial-time check applies to the federation target. `--federation-allow-private` or `SURFACE_FEDERATION_ALLOW_PRIVATE=1` opts in to loopback and private federation for lab or LAN use.

The local connector refuses a remote lookup or prekey response whose returned key or identity does not match the requested pubkey, and returns 502. `surface` treats a remote connector as untrusted for identity. The pubkey in `<pubkey>@<connector-url>` is the identity that is pinned. A lookup whose returned identity key differs is refused. Chat stays end-to-end encrypted on the direct path.
