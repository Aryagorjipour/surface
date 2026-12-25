# Changelog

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

## [Unreleased]

### Added

- Connector handlers take `Presence` and `RequestLog` instead of `*Store` and `*RedisCache`. Redis stays optional. Tracing uses an injected tracer provider. Accept and reject return domain errors; HTTP mapping stays in the handlers.
- `pkg/conv` holds the conversation loop, registry, handshake gate, and connect-attempt orchestration. It speaks in `pkg/transport.Transport` and takes dialers, timings, and a tracer provider through config. WebSocket, UDP punch, and relay carriers live in `internal/transportadapters`. These packages are a pre-release internal API and are not tagged.
- `pkg/mailboxclient` holds the client mailbox: local box, sealing, and opening. `pkg/connectorclient` is the Connector HTTP client, including proof-of-possession session tokens. Both packages return domain sentinel errors. These packages are a pre-release internal API and are not tagged.
- `pkg/session` holds the direct-chat codec. Handshake state is the exported `Handshake` type, and `ErrRefused` and `ErrFinished` are exported. `pkg/transport` defines a WebSocket-free `Transport` and an in-memory `Pipe`. These packages are a pre-release internal API and are not tagged.
- `surface` pins peer identity keys on first use in `surface-peers/<my-key>/pins.json`. A changed key for a known label or peer prints both fingerprints and keeps the old pin until `trust`. `fingerprint` shows the short hash, and `label` stores a local display name.
- User routes require a short-lived per-identity session token. Pending lists, connect, accept, reject, request status, punch, lookup, and mailbox calls are limited to the matching identity or request parties.
- `SURFACE_CONNECTOR_TOKEN` is an optional network-join token. When it is unset, the connector runs as an open public network and still requires per-identity session tokens.
- Public-network rate-limit defaults remain 60 requests per source host and 60 requests per identity key in a 60 second window, including auth, registration, lookup, and punch.
- Peer records are keyed by the unpadded base64url X25519 public key. `POST /peers` requires an X25519 challenge-response proof of possession and a short-lived session token for that key.
- `POST /auth/challenge` and `POST /auth/verify` issue that session token. Display labels stay local to each client.

### Changed

- The relay header is `surface-relay-v2` plus an HMAC token derived from the two identity keys and the request id. The request id is not written on that header. A `surface-relay-v1` header is refused.
- `session.PublicText` and `session.ParsePublic` use unpadded base64url. On store open, name-keyed `peers` rows are dropped.

### Fixed

- Session frames carry wire version 2. A bad or unauthenticated frame is dropped and the chat stays open. Replay tracking keeps a frame hash instead of the line.
- Mailbox drops authenticate the sender by mixing the sender-recipient X25519 shared secret into the sealing key. Format version 2 rejects version 1 blobs.

### Changed

- Compose, the just recipes, and the connector image publish punch as UDP 8081.
- A connector or Surface listen that is not loopback refuses to start without TLS unless `--insecure` or `SURFACE_INSECURE` is set. Loopback listens stay available for local dev.
- Stage and production just recipes refuse the local-stack token, Turso token, Redis password, and encryption key before a container starts.

v0.2.0 is the current tag.

[Unreleased]: https://github.com/Aryagorjipour/surface/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Aryagorjipour/surface/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/Aryagorjipour/surface/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Aryagorjipour/surface/releases/tag/v0.1.0
