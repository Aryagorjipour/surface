# Changelog

## [Unreleased]

## [0.7.3] - 2027-01-02

**The Hybrid Wire, Kept Alive**

This patch fixes the findings of an internal round-3 security and performance review of v0.7.2, which found no Critical or High issues. There is still no external audit.

### Security

- `pkg/connectorclient` and `pkg/mailboxclient` adopt a rotated session token only when `Surface-Session-Expires` is strictly after the expiry already stored. A delayed response from before a rotation cannot replace a newer token with an older one. `mailboxclient.SetSession` stores the token and its expiry together, and `surface` passes the expiry the connector client already holds.
- When channels are enabled, the connector creates SQLite tables `ds_key_packages`, `ds_channels`, `ds_handshake`, and `ds_messages` at start. The same migration still runs on the first Delivery Service request and stays idempotent. With channels disabled, those tables are not created.
- The `surface` direct WebSocket listener closes an upgraded peer that does not complete the session handshake within 15 seconds. Accepted and dialed WebSocket transports send a ping every 30 seconds and close the connection if the pong does not arrive within 10 seconds. Each WebSocket write has a 10 second budget. A live chat with no user messages stays open.

### Fixed

- `TestUDPOnlyBadV3RepliesDoNotFallback` waits until a v3-shaped failed reply is delivered and processed before ending the UDP attempt. A slow runner can no longer hit the old 400 ms deadline first and report `hard=false`. A bad v3 reply remains a hard failure and is not retried as wire-v2.

### Changed

- `SECURITY.md` and `DATA.md` state that when a 4096-slot rate-limit map is full, an evicted under-allowance id may return with a fresh counter, and a throttled id never does. Making room requires 4096 other distinct ids, each of which already has its own full allowance, so the total extra requests are bounded by the number of admissions.

## [0.7.2] - 2027-01-02

**The Hybrid Wire, Patched Twice**

This patch fixes the findings of an internal round-2 security and performance review of v0.7.1. There is still no external audit.

### Security

- Rate-limit maps for connector sources, connector keys, and inbound `/fed/v1/` sources never evict an id that is currently at or over its allowance. When a map of 4096 ids is full, the oldest id that is still under its allowance is evicted. If every entry is at or over its allowance, the new id is refused until a window ends.
- The `surface` direct WebSocket listener sets `ReadHeaderTimeout` to 5 seconds and `IdleTimeout` to 60 seconds. An incomplete request header is closed. After the upgrade, connection deadlines are cleared so a live chat is not cut by those HTTP timeouts.
- A local connector SQLite file, and any `-wal`, `-shm`, or `-journal` sidecar it creates, is mode 0600. An existing file is tightened to 0600 on start.
- Line-mode chat strips terminal escapes and other control characters from inbound peer lines and other peer-supplied strings before printing.
- `--trace-endpoint` and `OTEL_EXPORTER_OTLP_ENDPOINT` must be an `http://` or `https://` URL with a host. A bare `host:port` is refused at startup.
- Rotated session token ids stay until the original expiry. The connector never evicts a live rotation record. When the rotation book is full, a token past half-life keeps working without a new token header until it expires, and the client re-authenticates on HTTP 401. The book holds at most 16384 records.

## [0.7.1] - 2027-01-02

**The Hybrid Wire, Patched**

This patch fixes the findings of an internal round-1 security and performance review of v0.7.0. There is still no external audit.

### Security

- `GET /pending` authenticates the session before it reads the `key` query. An unauthenticated request receives the same 401 whether or not `key` is present.
- Mailbox `GET /mailbox/{slot}` checks the session before it parses the slot. An invalid session with an invalid slot returns the auth error.
- Inbound `/fed/v1/` requests apply a per-source cap before the body is read or the signature is verified. IPv4 sources use the host. IPv6 sources share one bucket per `/64`. The source map holds at most 4096 ids, drops idle ids after 60 seconds, and evicts the oldest id when the map is full.
- Session tokens last 5 minutes. When an authenticated request arrives with a token past half its life, the connector mints a fresh token and returns it in `Surface-Session-Token` and `Surface-Session-Expires`. The previous token stays valid for 30 seconds, then is refused. Rotated token ids are kept in a map of at most 4096 entries and dropped after the original expiry.
- The TURN relay refuses `CreatePermission` and `ChannelBind` to loopback, unspecified, `0.0.0.0/8`, link-local, RFC1918, IPv6 unique-local, site-local `fec0::/10`, CGNAT `100.64.0.0/10`, multicast, reserved `240.0.0.0/4`, IETF `192.0.0.0/24`, benchmarking `198.18.0.0/15`, the relay's own public and listen addresses, and IPv4 embedded in mapped, NAT64, 6to4, or IPv4-compatible forms of those ranges. `--allow-private-peers` or `SURFACE_RELAY_ALLOW_PRIVATE_PEERS` lifts only the loopback, private, link-local, CGNAT, and self refusals.
- Offline mailbox collect binds a held sender by the mailbox public key fingerprint. A peer held under an identity key or another local label can open mail sealed with the sender's local name. A drop that fails to open stays on the shelf until it expires, and `surface` prints `collect refused` with the error class. The version-2 blob format is unchanged, so v0.6.x and v0.7.0 senders stay compatible.
- Live sessions delete acknowledged frames from the resend map and keep opened-frame hashes only for the last `ReplayWindow` (1024) sequences. A replay at or below `highest-ReplayWindow` is refused. Resume still applies the peer's highest displayed sequence as an ack, so `Pending` retransmits only frames the peer has not displayed.
- The connector rate limiter drops idle source-host and identity-key entries after the 60 second window. The idle walk runs at most once per second. Each map holds at most 4096 ids. When a map is full, the id whose most recent stamp is oldest is evicted and the new id is admitted. IPv6 sources share one bucket per `/64`. IPv4-mapped addresses use the IPv4 bucket.
- Federation outbound lookup, prekey, connect, and ICE calls now enforce `SURFACE_FEDERATION_ALLOW` and `SURFACE_FEDERATION_BLOCK` before any request. A refused origin returns 403 and is not contacted. Origins must be `http` or `https` with no userinfo, and the connector compares a canonical scheme and host:port to the lists. Remote lookup and prekey responses must bind the returned key and identity to the requested pubkey, otherwise the connector returns 502. Federation HTTP clients do not follow redirects. A 3xx response is a 502 failure.
- Federation dials refuse loopback, private, link-local, metadata, and other special-use addresses, including IPv6 forms that embed those IPv4 addresses. The check runs on the resolved IP at connect time. Lab or LAN federation needs `--federation-allow-private` or `SURFACE_FEDERATION_ALLOW_PRIVATE=1`. Federation HTTP clients ignore `HTTP_PROXY`, `HTTPS_PROXY`, and other proxy environment variables.

### Fixed

- A path-like `my-key` argument now reports `my-key` instead of `SURFACE_IDENTITY_SEED`.
- `surface` prints `collect refused unauth` once per unopenable drop id. The drop still stays on the shelf until it expires. The printed-id set holds at most 4096 ids.

### Changed

- Session token lifetime is 5 minutes. `pkg/connectorclient` swaps to a rotated token from the response headers and, on HTTP 401, runs the existing challenge flow once and retries the request once.
- The relay peer deny list lives in `internal/netguard`. Relay semantics are unchanged: unspecified, `0.0.0.0/8`, multicast, `240.0.0.0/4`, `192.0.0.0/24`, `198.18.0.0/15`, and `fec0::/10` stay refused even with `--allow-private-peers`.

## [0.7.0] - 2027-01-02

**The Hybrid Wire**

This release covers S15 (the live hybrid `wire-v3` design RFC, `X25519 + ML-KEM-1024` handshake, known-v3 pins, `--live-pq-only`, desk badges and handshake notices, handshake measurements, and post-quantum MLS tracking). Hybrid `ML-KEM-1024` covers the live 1:1 handshake, pairwise groups on those live sessions, default offline start, and the hybrid mailbox wrap. MLS Suite 1 shared channels and groups stay classical. Wire-v2 fallback is classical. The Double Ratchet after hybrid start and identity/prekey signatures also stay classical.

### Added

- Live 1:1 sessions offer hybrid `wire-v3` (`X25519 + ML-KEM-1024`) first. A received `wire-v3` reply that fails is refused and is not retried as `wire-v2`. Fallback to classical `wire-v2` happens only when the carrier closes or the attempt times out before any `wire-v3` reply arrives. Wire-v2 fallback is classical.
- After a peer identity completes `wire-v3` once, `pins.json` records that key in optional `known_v3`. Later `wire-v2` offers from or to that identity are refused. `pins.json` stays version 1, and older pin files without `known_v3` still load.
- `--live-pq-only` and `SURFACE_LIVE_PQ_ONLY` (`1`, `true`, or `t`) refuse classical `wire-v2`. That setting is independent of `SURFACE_ALLOW_CLASSIC_FALLBACK`. `surface --help` documents both.
- The desk shows the focused live crypto badge: hybrid `wire-v3 · hybrid X25519+ML-KEM-1024 · live`, or classical fallback `wire-v2 · classical X25519 · live`. A resumed session keeps that badge.
- The one-time classical fallback notice, the tampered `wire-v3` reply warning, and the strict-mode refusal reason appear as visible desk status lines. Line-mode and CLI output print the same lines.
- Datagram carriers split `wire-v3` sealed ICE frames and UDP session frames larger than 1,200 B into two fragments. `wire-v2` frames of any size stay byte-identical, so a long classical chat line still reaches a v0.6.x peer. A relay-only ICE test against the stock `internal/relay` TURN server completes a `wire-v3` handshake and one chat line each way.
- On UDP, a junk or failed reply is ignored until the `wire-v3` deadline. The first valid `wire-v3` reply finishes the handshake. If the deadline passes after a failed `wire-v3`-shaped reply, the attempt is refused and is not retried as `wire-v2`.
- Design RFC for live hybrid `wire-v3` (`X25519 + ML-KEM-1024`) in `docs/s15-wire-v3-rfc.md`.
- Handshake size and latency measurements for `wire-v2` and `wire-v3` in `docs/reviews/s15-wire-v3-bench.md`.
- Post-quantum MLS tracking is in `docs/reviews/s15-pq-mls-tracking.md`. MLS Suite 1 shared channels and groups stay classical.

### Changed

- `SECURITY.md` and the README Limits section describe live `wire-v3`. Hybrid `ML-KEM-1024` covers the live 1:1 handshake and offline PQXDH. MLS Suite 1 shared channels and groups stay classical. Ed25519 signatures and the Double Ratchet DH steps stay classical. Wire-v2 fallback is classical. First-contact fallback can be forced by a close or timeout; the classical badge, the known-v3 pin, and strict mode are the mitigations.

## [0.6.0] - 2027-01-02

**The Honest Desk**

This release covers S13 (per-path post-quantum vs classical limits in `SECURITY.md` and `README.md`), M2 (persisted pending pins and offline session crypto modes, plus pure View snapshots), M3 (crypto and verification badges and a fail-closed key-change send gate), and M4 (unified Lobby/Peers/Channels pane, first-run onboarding, and `?`/`F1` help with `F2` details). Hybrid `ML-KEM-1024` still covers default offline start and the hybrid mailbox wrap. Live `wire-v2` chats, pairwise groups, and MLS suite 1 stay classical. The Double Ratchet after hybrid start and identity/prekey signatures also stay classical.

### Added

- The desk shows each conversation's crypto mode from recorded state: live `wire-v2 · classical X25519 · live`, async `PQXDH · hybrid start · classical ratchet`, classic fallback `! X3DH · classical fallback`, `async · crypto unknown` when an older session has no stored mode, and `MLS-classical` for shared MLS channels.
- Verification badges are `✓ verified`, `? unverified`, and `! key changed`. A pending pinned-key change stays visible after restart, blocks message sends to that peer in 1:1 chats and in any multi-member chat that includes the peer, and keeps the compose draft. `trust <ref>` accepts the new key as unverified; `verify <key>` is a separate step.
- `Esc` returns focus to the left pane and keeps the compose draft. `Ctrl+U` clears compose.
- Mailbox `leave` and queued live-chat resume sends also refuse a peer with a pending key change, so those paths cannot write chat bytes until `trust`.
- The desk left pane lists `Lobby`, `Peers`, and `Channels`. MLS group chats and one-way broadcast channels open from that list. A broadcast subscriber can type only `:` or `/` commands. The eleven `channel` verbs work from the desk with the same results as the CLI.
- First-run Lobby shows the full 43-character X25519 public key and three starter actions. Keys `1`, `2`, and `3` prefill a command without submitting it. Onboarding does not show a `<pubkey>@<connector-url>` address.
- `?` from a navigation pane and `F1` from any focus open help. `F2` opens identity or conversation details. Closing either overlay restores the previous focus.
- The desk layout covers `80×24`, `46×13`, `40×10`, and a too-small `39×9` screen. `NO_COLOR` and `SURFACE_ASCII=1` keep the same structure without color or Unicode UI glyphs.
- A compose line, including a `::` literal, is sent only to the active view. Channel and async views no longer fall through to a focused live conversation, and Lobby refuses a chat line that has no send target.

### Changed

- `SECURITY.md` lists a per-path cryptographic assumptions matrix, and `README.md` has a `## Limits` section. Hybrid `ML-KEM-1024` currently covers default offline start and the hybrid mailbox wrap. Live `wire-v2` chats, pairwise groups, MLS suite 1 channels, the Double Ratchet after hybrid start, and identity/prekey signatures remain classical. This note follows the protection-boundary question raised by `@epure_liviu` (https://x.com/epure_liviu/status/2136909537294606664).
- Desk command output in the TUI is written to the transcript instead of a warning toast. Real warnings, including key-change and classical-fallback notices, stay on the existing warning path.
- A pending pinned-key change is saved in `pins.json` and restored after restart. `pins.json` stays version 1. A failed save still keeps the in-memory pending change and reports `peer pins were not saved`.
- Offline session crypto mode (`pqxdh` or `classic-x3dh`) is saved in `surface-prekeys/<key>/store.json` as optional `session_modes` and restored after restart. v0.5.1 pin and prekey files load without a migration step.

## [0.5.1] - 2026-12-26

**The Second Server, Readable**

TUI usability patch. Paste works in the compose bar, chat and log lines wrap to the pane, and local labels are the primary peer names with a compact short-key fallback. The X25519 public key remains the cryptographic identity.

### Fixed

- Compose-bar paste accepts `tea.KeyRunes` paste events and sanitizes control characters and newlines so 43-character public keys and `<pubkey>@<connector-url>` addresses land on the single-line compose bar.
- Chat and log panes wrap to the pane width, keep `you:` / `peer:` styling on continuation lines, and scroll against the wrapped display lines.
- Peers pane, chat header, status lines, lookup/connect output, and incoming invite toasts show a local label when one exists, otherwise a compact short key. Connect, accept, and reject still use the full public key.

## [0.5.0] - 2026-12-26

**The Second Server**

This release covers S11 (forward license switch to GNU AGPL-3.0, a commercial license option in `LICENSE-COMMERCIAL.md`, and the CLA in `CLA.md` with `.github/workflows/cla.yml`), S07 (shared MLS group chats and one-way broadcast channels under RFC 9420, plus the connector Delivery Service under `/ds/`), and S12 (connector-to-connector federation between self-hosted networks, addressed as `<pubkey>@<connector-url>` over signed `/fed/v1/`). v0.5.0 is licensed under GNU AGPL-3.0. Releases `v0.1.0` through `v0.4.0` remain MIT-licensed at their git tags. `pkg/session`, `pkg/conv`, `pkg/mls`, and `pkg/connectorclient` are the first public `v0.x` Go core packages, past the S09+S11 gate. Those `v0.x` APIs may still evolve before `v1.0`. The crypto and MLS stack has internal reviews (`docs/reviews/s07-mls-review.md`, `docs/reviews/s09-crypto-review.md`, `docs/reviews/s10-pq-review.md`) and has not had an external cryptographic audit yet.

### Changed

- `LICENSE` switched forward to GNU AGPL-3.0. Releases `v0.1.0` through `v0.4.0` remain MIT-licensed at their git tags.
- `pkg/session`, `pkg/conv`, `pkg/mls`, and `pkg/connectorclient` are public `v0.x` Go core packages. Those `v0.x` APIs may still evolve before `v1.0`.

### Added

- `NOTICE`, `LICENSE-COMMERCIAL.md`, `CLA.md`, and `.github/workflows/cla.yml`.
- S07 MLS shared-channel core (`pkg/mls`) with RFC 9420 suite 1, group and broadcast modes, and official working-group test vectors.
- Connector Delivery Service routes under `/ds/` that store MLS ciphertext, enforce commit epochs, and gate broadcast uploads. The service stays off unless `SURFACE_CHANNELS` or `--channels` is set.
- Internal S07 MLS review in `docs/reviews/s07-mls-review.md`.
- S07 shared MLS group chats and one-way broadcast channels: `surface channel` CLI and desk verbs, Delivery Service client calls, local channel state, end-to-end HTTP tests, and a 250-member load benchmark.
- S12 connector-to-connector federation. A remote peer is addressed as `<pubkey>@<connector-url>`. Federating connectors exchange signed `/fed/v1/` lookups, connect requests, accept status, and ICE signaling. Federation stays off unless `--federation` or `SURFACE_FEDERATION=1` is set.

## [0.4.0] - 2026-12-26

**The Turning Key**

This release closes out S05 (explicit optional Redis and single-node connector topology), S06 (pairwise small groups up to 32), S08 (operator TURN relay and ICE NAT traversal), S09 (X3DH prekeys, Double Ratchet, offline mailbox start, and symmetric Safety Numbers), and S10 (hybrid post-quantum `X25519 + ML-KEM-1024` PQXDH and nested `crypto/hpke` mailbox seal, Go stdlib only). v0.4.0 is MIT-licensed. The X3DH, Double Ratchet, and hybrid PQ implementations have internal reviews (`docs/reviews/s09-crypto-review.md`, `docs/reviews/s10-pq-review.md`, `docs/reviews/s10-pq-measurements.md`) and have not had an external cryptographic audit yet.

### Added

- Connector and `pkg/connectorclient` publish and fetch optional signed ML-KEM-1024 prekeys (`pq_prekey_id`, `pq_prekey`, `pq_prekey_sig`). Upload verifies the full bundle and rejects a partial or invalid PQ bundle with `400`. Classic S09 bundles stay accepted.
- `surface` offline start defaults to hybrid PQXDH (`InitiatePQXDH` / `RespondPQXDH`). Classic fallback requires `SURFACE_ALLOW_CLASSIC_FALLBACK=1` and prints a visible downgrade warning. Offline mailbox lines wrap with hybrid HPKE when the peer ML-KEM-1024 key is available.
- Mailbox lines may be up to 16384 bytes so hybrid PQXDH v2 envelopes and hybrid HPKE blobs transit the shelf.
- Internal S10 hybrid PQ review in `docs/reviews/s10-pq-review.md`.
- Hybrid PQXDH in `pkg/session`: signed ML-KEM-1024 prekeys, `InitiatePQXDH` / `RespondPQXDH` (`X25519 + ML-KEM-1024`), versioned envelope v2 for hybrid initial messages, and explicit classic fallback with a visible warning. Classic `InitiateX3DH` callers stay compatible.
- Hybrid HPKE mailbox seal (`SealMailboxHybrid` / `OpenMailboxHybrid`) using Go stdlib `crypto/hpke` with nested X25519 and ML-KEM-1024.
- S10-1 bundle-size and handshake-latency measurements in `docs/reviews/s10-pq-measurements.md`.
- Connector prekey-bundle publish and fetch (`PUT`/`POST /prekeys`, `GET /prekeys/{pubkey}`). Upload requires the S01 session identity to match `IdentityKey` and a valid signed-prekey signature. Fetch pops at most one unused one-time prekey and still returns the bundle when none remain.
- Offline X3DH mailbox envelopes. Alice can fetch Bob's bundle, deposit the initial and follow-up Double Ratchet messages while Bob is offline, and Bob can `RespondX3DH` after collecting the mailbox.
- `surface` safety-number display, local verified-state persistence, and key-change clearing of that verified flag. Commands: `safety`, `verify`, `unverify`, and `start`.
- Internal S09 cryptographic review in `docs/reviews/s09-crypto-review.md`.
- `pkg/session` X3DH prekey bundles, Double Ratchet, and deterministic safety numbers. Async initiation works while the responder is offline, one-time prekeys are single-use, and the live wire-v2 `Session` codec is unchanged.
- Authenticated ICE signaling on the connector (`POST`/`GET /requests/{id}/ice`) scoped to the two request parties. The connector keeps credentials and candidates in memory with a bounded size and TTL, and stores no chat content.
- `pion/ice/v4` transport adapter. Session frames are length-prefixed and sealed on the ICE path so request ids, peer names, and chat text do not appear on a TURN relay.
- Operator-run TURN relay (`cmd/relay`, `internal/relay`) using pion/turn. Credentials are short-lived TURN REST tokens bound to the identity public key. Paid/enterprise entitlement gating, live revoke, and per-identity byte accounting with quota enforcement are included. `POST /relay/credentials` issues those credentials to an authenticated connector session.
- `pkg/conv` pairwise small groups. A group fans each line out once per remote member over that member's existing 1:1 session, caps membership at 32, and authenticates add, remove, and leave with ed25519. Failed members are reported without blocking delivery to the rest of the group.

### Changed

- `surface` connects with a direct WebSocket when the peer listen address is reachable, otherwise with ICE. `POST /relay/credentials` returning not entitled or not configured does not fail the attempt; ICE continues with host or STUN candidates, or with a self-hosted TURN URL from `--relay` or `SURFACE_RELAY`. When connector credentials are unavailable, that self-hosted TURN URL uses `SURFACE_RELAY_USERNAME` and `SURFACE_RELAY_PASSWORD`.
- `--punch` is accepted and ignored. The custom UDP ticket punch and the cleartext TCP relay header path are no longer used for chat.
- Redis enablement is explicit. `SURFACE_REDIS=on|off` is trimmed and case-insensitive. `SURFACE_REDIS=off` disables Redis even when an address is set. `SURFACE_REDIS=on` requires a non-empty address. When `SURFACE_REDIS` is unset, a non-empty address enables Redis. `redis:6379` is a real address.
- The supported connector topology is a single node. Redis stays optional and only keeps pending requests across a restart and a peer cache. Chat sessions never traverse the connector; reconnect and resume stay in `pkg/session`.

### Internal

- The packages under `pkg/` remain internal and pre-release. They are not a public or stable Go library yet. Public library release waits on S11.

## [0.3.0] - 2026-12-25

**The Key Is the Name**

This release covers Wave 1 (S01, S02, S04) and Wave 2 (S03). Upgrade the connector and every Surface client together. v0.2.0 clients, mailbox drops, and relay headers do not interoperate with v0.3.0.

### Breaking Changes

- **Wire protocol v2.** Session handshake, resume, and chat frames carry wire version 2. HKDF labels moved to `-v2`. The handshake MAC covers a length-prefixed transcript of message type, wire version, request id, caller, target, both identity public keys, and both ephemeral public keys. HKDF `info` length-prefixes label, caller, and target. A mismatched version is rejected with `session.ErrVersion`.
- **Mailbox v2.** Mailbox drops use format version 2 and HKDF info `surface-mailbox-v2`. The sealing key mixes the ephemeral-recipient X25519 secret with the sender-recipient static-static X25519 secret, so a blob that only claims a sender fingerprint cannot open. Version 1 blobs are rejected.
- **Public-key primary identity.** Peer identity is the unpadded base64url X25519 public key (43 characters). `session.PublicText` and `session.ParsePublic` use that encoding. Display labels stay local to each client. On store open, the connector drops legacy name-keyed `peers` rows.
- **Vault removed.** The connector no longer reads HashiCorp Vault. Startup secrets come from `SURFACE_*` environment variables, each with an optional `*_FILE` path whose contents are trimmed. Required: `SURFACE_TURSO_URL`, `SURFACE_TURSO_TOKEN`, and `SURFACE_ENCRYPTION_KEY`. Optional: `SURFACE_CONNECTOR_TOKEN`, `SURFACE_REDIS_ADDR`, and `SURFACE_REDIS_PASSWORD`. `--secret-store-addr`, `VAULT_ADDR`, and `VAULT_TOKEN` are gone.
- User routes require a short-lived per-identity session token from `POST /auth/challenge` and `POST /auth/verify`. `POST /peers` also requires an X25519 challenge-response proof of possession for that key.
- The relay header is `surface-relay-v2` plus an HMAC token derived from the two identity keys and the request id. The request id is not written on that header. A `surface-relay-v1` header is refused.
- A connector or Surface listen that is not loopback refuses to start without TLS unless `--insecure` or `SURFACE_INSECURE` is set.

### Security

- AES-GCM authenticates the chat frame header (type, wire version, sequence, ack, and length) as additional data. Ack is applied only after a successful open.
- A frame that fails to parse, authenticate, or match the next sequence is dropped. The live session stays open. Replay tracking keeps a SHA-256 of each accepted frame instead of the plaintext line.
- Handshake and HKDF inputs are length-prefixed, so swapped names or identity keys fail MAC verification and `("ab","c")` derives a different key from `("a","bc")`.
- Mailbox sender authentication uses the sender-recipient static-static X25519 secret. A forged blob that claims another peer's fingerprint fails to open.
- `surface` pins peer identity keys on first use in `surface-peers/<my-key>/pins.json`. A changed key for a known label or peer prints both fingerprints and keeps the old pin until `trust`.
- Pending lists, connect, accept, reject, request status, punch, lookup, and mailbox calls are limited to the matching identity or request parties.
- Public-network rate-limit defaults remain 60 requests per source host and 60 requests per identity key in a 60 second window, including auth, registration, lookup, and punch.
- Stage and production just recipes refuse the local-stack token, Turso token, Redis password, and encryption key before a container starts.

### Added

- `POST /auth/challenge` and `POST /auth/verify` issue a short-lived session token bound to the client public key.
- `SURFACE_CONNECTOR_TOKEN` is an optional network-join token. When it is unset, the connector runs as an open public network and still requires per-identity session tokens.
- Each connector secret name accepts a `*_FILE` variant whose value is a path.
- `fingerprint` shows the short hash of a public key. `label` stores a local display name. `trust` accepts a changed pin after a key-change warning.

### Changed

- Compose, the just recipes, and the connector image publish punch as UDP 8081.
- Loopback listens stay available for local dev. The local compose stack sets `SURFACE_INSECURE` so that cleartext bind is allowed on that stack only.
- Builds use Go 1.27.5 and golang.org/x/net v0.64.0.

### Removed

- HashiCorp Vault, the Vault client dependency, and the Vault service in the local compose stack.
- `--secret-store-addr`, `VAULT_ADDR`, and `VAULT_TOKEN`.
- Name-keyed connector peer identity and connector-stored display labels.

### Internal

- S03 is pre-release internal architecture cleanup. The packages under `pkg/` are not a public or stable Go library yet. Public library release is held until after S09 and S11.
- `pkg/session` holds the direct-chat codec. Handshake state is the exported `Handshake` type, and `ErrRefused` and `ErrFinished` are exported.
- `pkg/transport` defines a WebSocket-free `Transport` and an in-memory `Pipe`. WebSocket, UDP punch, and relay carriers live in `internal/transportadapters`.
- `pkg/mailboxclient` holds the client mailbox: local box, sealing, and opening. `pkg/connectorclient` is the Connector HTTP client, including proof-of-possession session tokens. Both packages return domain sentinel errors.
- `pkg/conv` holds the conversation loop, registry, handshake gate, and connect-attempt orchestration. It speaks in `pkg/transport.Transport` and takes dialers, timings, and a tracer provider through config.
- Connector handlers take `Presence` and `RequestLog` instead of `*Store` and `*RedisCache`. Redis stays optional. Tracing uses an injected tracer provider. Accept and reject return domain errors; HTTP mapping stays in the handlers.

## [0.2.0] - 2026-11-27

**The Borrowed Relay**

### Added

- A configured relay can carry a live chat only until a direct handshake succeeds, and no longer than 20 seconds. The same chat keeps its lines, then the relay stops.
- `/limit` sets the session chat limit from 1 to 32. `/limit save` writes `surface-limits/config.json` with an audit row. `/audit` shows recent rows, and `/audit apply` writes a new row from an older one.
- The status line warns in yellow one chat under the limit and in red when the limit is reached. Open chats stay open if the limit is lowered.

### Changed

- A failed attempt with a relay says `direct connection was not established in time; the temporary relay has stopped`. With no relay it says `direct connection was not established`.
- `--max-chats`, `SURFACE_MAX_CHATS`, or the config file applies to that run only and does not change the saved limit.
- Builds use Go 1.27.4.

## [0.1.1] - 2026-10-21

**The Quiet Relay**

### Added

- Connector container image is published to GHCR on release tags (`ghcr.io/aryagorjipour/surface-connector`).

### Changed

- Release workflow now builds and pushes the connector image alongside the binaries and SLSA attestation.

## [0.1.0] - 2026-10-21

First public release.

### Added

- With `--census` or `SURFACE_CENSUS` set, an authenticated caller can read `GET /operator/peers` and `GET /operator/pending`. Each body is a count. Both routes stay off unless that setting is on.
- A tag `vMAJOR.MINOR.PATCH` publishes `connector` and `surface` binaries, `SHA256SUMS`, and a signed SLSA provenance attestation.
- A direct chat uses a fresh key for each message. The current key cannot read earlier messages.
- With `SURFACE_MAILBOX` set to a positive duration, Surface can leave one short encrypted line for a peer who is not in a chat. The connector stores the ciphertext until that peer collects it, or until the duration ends.
- One Surface can keep several direct chats at once. `--max-chats` / `SURFACE_MAX_CHATS` sets the ceiling (default 4). `/focus` and `/chats` switch among live conversations without closing inactive sockets.
- Surface desk shows system and connection events as timed toasts instead of transcript lines.
- Surface desk supports mouse wheel scroll and click to focus panes, select peers, and dismiss toasts.
- Surface desk uses Lip Gloss styling for pane titles, chat roles, status, compose, and toast overlays.
- `just help` starts the dev Connector, a dev Surface from source, and the stage or production Connector.

### Fixed

- Accept and status responses no longer carry an admission proof. Each Surface derives the handshake key from the two peer identities snapped onto the request. Accept and reject apply only while the request is pending. A second connect for that pending pair returns the original id.
- An enabled Redis address requires a password. Request values are sealed with the same AES-GCM key as peer addresses in SQLite. A failed write fails the HTTP call.
- `--tls-cert` with `--tls-key` serves the Connector over TLS. `--direct-cert` with `--direct-key` uses `wss` for the direct socket. Leaving both unset keeps local cleartext.
- Builds use Go 1.27.3 and golang.org/x/net v0.60.0.
- The local stack allows 240 requests per source per minute, so two Surfaces on one machine can poll, connect, and accept. A refused call is reported as `too many requests`.
- A file-backed connector store keeps one SQLite connection open, so two peers can register together.
- Connector spans record the route endpoint and the HTTP status.
- A blocked direct chat prints `traversal failed`.
- `surface` accepts `--relay` and `--punch`. The connector accepts `--punch`.
- Connector `GET /health`, probed by `connector --ready`.
- The local compose file bootstraps its dev secrets before the connector starts.
- Terminal chat between two peers.
- A connector that only introduces the peers. It does not carry the chat.
- After both peers accept, they talk directly.
- A local run of the connector is published under `deployments/`, with a cache and a secret store beside it. The chat program itself is not part of that local stack.

[Unreleased]: https://github.com/Aryagorjipour/surface/compare/v0.7.3...HEAD
[0.7.3]: https://github.com/Aryagorjipour/surface/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/Aryagorjipour/surface/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/Aryagorjipour/surface/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/Aryagorjipour/surface/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/Aryagorjipour/surface/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/Aryagorjipour/surface/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/Aryagorjipour/surface/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/Aryagorjipour/surface/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Aryagorjipour/surface/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Aryagorjipour/surface/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/Aryagorjipour/surface/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Aryagorjipour/surface/releases/tag/v0.1.0
