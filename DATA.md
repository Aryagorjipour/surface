# What v0.7.3 stores

This page lists stored data for v0.7.3. Run steps are in [deployments/README.md](deployments/README.md). v0.7.3 is licensed under GNU AGPL-3.0. v0.4.0 remains MIT-licensed at its tag.

## Connector topology

The supported connector topology is a single node. Peers live in SQLite
or libSQL. Pending connect requests stay in process memory. ICE signaling
state, published prekey bundles, and the rate limiter are also
process-local.

Redis is optional. It provides three things: pending connect requests
survive a connector restart, the connector keeps a peer cache, and
published prekey bundles survive a restart.

Leave the Redis address empty, or set `SURFACE_REDIS=off`, to disable
Redis. `SURFACE_REDIS=off` disables Redis even when an address is set.
Set a Redis address, including `redis:6379`, to enable Redis.
`SURFACE_REDIS=on` requires a non-empty address. When `SURFACE_REDIS`
is unset, a non-empty address enables Redis. An enabled address
requires `SURFACE_REDIS_PASSWORD`.

Chat sessions never traverse the connector. Long-lived connection
continuity, reconnect, and resume are a client and transport concern
(`pkg/session` resume).

## Peer rows

The connector stores peers in the SQLite table `peers`.

`key`, `state`, `last_seen`, `identity`, and `mailbox_key` are plaintext. `key` is the unpadded base64url text of the peer X25519 public key (43 characters). `identity` is the same public key. `mailbox_key` is the mailbox public key bound at register, or empty when the mailbox is off. `address` is AES-GCM ciphertext in `address_enc`, with the nonce in `address_nonce`. The key is `SURFACE_ENCRYPTION_KEY`.

On open, the connector drops any `peers` row whose `key` is not a canonical unpadded base64url 32-byte public key. Display labels are not stored.

Prune deletes a row whose `last_seen` is strictly older than now minus the silence window. The silence window is three times the heartbeat. The default heartbeat is 30 seconds, so the window is 90 seconds.

The connector process can read every column. Anyone who can read the database file can read the plaintext columns. Reading `address` also needs `encryption_key`.

A caller with a valid per-identity session token can look up a peer. When a join token is configured, that token is also required. The response includes `key`, `address`, `state`, and `identity`.

`turso_url` accepts a local libSQL `file:` URL or a hosted libSQL URL. A Turso cloud account is not required. The dev stack uses `file:/app/data/surface.db`. A local database file, and any `-wal`, `-shm`, or `-journal` sidecar, is mode 0600. The connector tightens an existing file to 0600 on start.

## Redis peer cache

When Redis is on, the connector writes the key `peer:<key>`.

The value is JSON. The fields are `key`, `address`, `state`, `identity`, and `last_seen`. The address and the identity are plaintext.

The TTL is the silence window.

Redis is off when `SURFACE_REDIS=off`, or when `SURFACE_REDIS` is unset and the address is empty. `redis:6379` is a real address. An enabled address requires `SURFACE_REDIS_PASSWORD`.

Anyone who can read that Redis can read the peer cache.

## Redis requests

The key `req:<id>` holds one request. The value is AES-GCM, using the same `encryption_key` as peer addresses. The first 12 bytes are the nonce. The plaintext JSON includes `request_id`, `from_key`, `from_address`, `from_identity`, `to_key`, `to_identity`, `status`, `created`, and `expires_at`. A federated request also stores `from_origin`, or `remote_origin` and `remote_id`.

The key `pending:<to_key>` is a set of request ids. Those ids are plaintext.

The TTL is the request lifetime. The default is 10 minutes.

## Prekey bundles

`PUT /prekeys` and `POST /prekeys` store the caller's X3DH identity key, signing key, signed prekey, signed-prekey signature, unused one-time prekey public keys, and the optional signed ML-KEM-1024 prekey (`pq_prekey_id`, `pq_prekey`, `pq_prekey_sig`). The identity key must match the S01 session. A partial or invalid PQ bundle is rejected. Classic bundles without PQ fields stay accepted. `GET /prekeys/{pubkey}` returns that public bundle and removes at most one unused one-time prekey. Consumed one-time prekey ids stay recorded so a later upload cannot hand the same id out again.

An upload may carry at most 100 one-time prekeys. The connector stores at most 200 unused one-time prekeys for one peer. The ML-KEM-1024 encapsulation key is 1568 bytes. Its Ed25519 signature is 64 bytes.

Without Redis, those rows live in connector process memory and a restart drops them. When Redis is on, the connector keeps the same public material under `pkb:`, `pku:`, `pkh:`, and `pkc:` so a restart can still serve published bundles. `pkb:` holds the public bundle JSON, including any PQ fields. Private prekey halves stay on the `surface` machine.

## Local prekey and ratchet store

`surface` writes `surface-prekeys/<my-key>/store.json`. The file mode is 0600. The directory mode is 0700. The connector does not read this file.

The file stores a prekey snapshot and optional offline ratchet sessions. The snapshot holds signed-prekey private halves, unused one-time prekey private halves, consumed one-time prekey ids, and signed ML-KEM-1024 decapsulation keys. Each session entry is the Double Ratchet state for one peer public key: local and remote ratchet keys, root and chain keys, counters, skipped message keys, and associated data. Optional `session_modes` records whether that offline session started with `pqxdh` or `classic-x3dh`. Older sessions without a recorded mode stay readable and show as crypto unknown.

An S09 `store.json` without PQ fields loads, generates a signed ML-KEM-1024 prekey, and keeps existing sessions. Anyone who can read this file can use those private keys.

## Process memory

`byID` keeps those same request fields for the request lifetime. `byToKey` keeps the ids for each target. A restart drops this memory. With Redis off, the memory is the only copy of a pending request.

The rate limiter also keeps request times in the process. Redis is not required for these limits. The public-network defaults are 60 requests per source host and 60 requests per identity key in a 60 second window. Those allowances cover `POST /auth/challenge`, `POST /auth/verify`, `POST /peers`, `GET /peers/{key}`, ICE signaling routes, punch HTTP routes, and UDP punch ticket observations. The source-host map and the identity-key map each drop an idle id after that window and hold at most 4096 ids. Inbound `/fed/v1/` uses a separate source-host map with the same 4096 cap, idle sweep, and eviction rule, and that cap runs before the body is read or the signature is checked. When a map is full, the oldest id that is not currently at or over its allowance is evicted and the new id is admitted. An evicted under-allowance id may return with a fresh counter. A throttled id never does: an id that is at or over its allowance stays until its window ends, and it is never evicted or refreshed. If every entry is at or over its allowance, the new id is refused. Making room requires 4096 other distinct ids, each of which already has its own full allowance, so the total extra requests are bounded by the number of admissions. IPv6 sources share one bucket per `/64`. IPv4-mapped addresses use the IPv4 bucket. The dev compose file sets `SURFACE_SOURCE_ALLOWANCE` to 240.

Proof-of-possession challenges stay in process memory. Each challenge holds an id, a nonce, the client public key, and an ephemeral X25519 private key. A challenge is single-use and expires after 60 seconds. The map holds at most 4096 live challenges. A restart drops every challenge.

A successful verify issues a short-lived session token bound to that public key, and to the mailbox key when verify included one. The token is an HMAC over the public key, the expiry, and that mailbox key. The HMAC secret is process-local. A restart invalidates outstanding tokens. Tokens last 5 minutes. After half that life, an authenticated request receives a fresh token in `Surface-Session-Token` and `Surface-Session-Expires`. The previous token is accepted for 30 seconds, then refused. Rotated token ids stay in process memory, at most 16384 entries, until the original expiry. The book never drops a live record to make room. When the book is full, the current token stays accepted with no new token header until it expires.

## Mailbox table

The mailbox stays off unless `SURFACE_MAILBOX` is a positive duration on the connector and on `surface`.

On the connector, a positive duration creates the SQLite table `mailbox` and mounts the mailbox routes. The columns are `id`, `slot`, `body`, and `expires_at`. A missing or empty duration leaves the mailbox off. The connector then drops the table and mounts nothing. A duration that is set and not positive is refused at startup.

`slot` is the SHA-256 of the recipient public key. `body` is the sealed blob. The table has no column for a peer name or a public key. The outer blob format version is 2. The blob header still contains a SHA-256 fingerprint of the sender public key and an ephemeral X25519 public key. The sealing key mixes the ephemeral-recipient X25519 secret with the sender-recipient static X25519 secret, so a blob that only claims a sender fingerprint cannot open. The sender name and the line are inside the AES-GCM ciphertext. Version 1 blobs are rejected.

`Leave` stages one line. The line is at most 16384 bytes. That bound holds a hybrid PQXDH v2 envelope and a hybrid HPKE mailbox blob. The connector stage route accepts a body of at least 32 KiB so those sealed drops fit.

When `start` finds a peer ML-KEM-1024 prekey, `surface` first wraps the session line with nested `crypto/hpke` (`SealMailboxHybrid`) to the peer mailbox X25519 key plus that PQ prekey. The wrapped line uses the prefix `surface-hpke-v1:`. Opening that wrap needs both the mailbox X25519 private key and the ML-KEM-1024 private key. The outer mailbox seal still applies after that wrap. A classic mailbox line has no hybrid wrap.

`expires_at` is the stage time plus the connector duration. A maintenance pass deletes the row once `expires_at` has passed. The default pass interval is 1 second.

A caller proves possession of its mailbox private key during `/auth/verify`. The issued session token binds that verified mailbox key. `PUT /mailbox/{id}` requires that verified key and a matching sender fingerprint. `GET /mailbox/{slot}` and `DELETE /mailbox/{id}` allow only the slot of the verified mailbox key. Knowing another peer's mailbox public key is not enough. Opening a classic line needs the recipient mailbox private key and the sender public key in that client's mailbox book. The book name is a local label. Opening binds the sender by that mailbox public key fingerprint, not by the sender's local display name sealed in the blob. A drop that cannot be opened stays on the shelf until `expires_at`, and `surface` prints `collect refused` with the error class once per drop id. A drop is deleted from the shelf only after it is opened and stored in the local inbox. Opening a hybrid line also needs the local ML-KEM-1024 private key.

## Mailbox files on the surface machine

When its mailbox duration is positive, `surface` writes `surface-mailbox/<my-key>/`.

That directory holds `identity`, `book`, `outbox`, and `inbox`. `book` stores peer names and public keys in the clear. `identity` is the mailbox private key, mode 0600. The connector does not receive this directory.

This mailbox key is separate from the chat identity in the Identity seed section.

## Census

Census is off unless you set `--census` or a true `SURFACE_CENSUS` value. True values are `1`, `true`, and `t`, in any letter case. `0`, `false`, `f`, and a blank value stay off. Any other value is refused at startup.

`GET /operator/peers` and `GET /operator/pending` require the join token. A missing or wrong token is rejected before the census setting is consulted. When no join token is configured, those operator routes stay unauthorized. With a valid token, census off returns 404. With a valid token, census on returns a JSON count. The responses do not list peers.

## Chat limit file

`surface` keeps `surface-limits/config.json` in its working directory. The file mode is 0600. The directory mode is 0700.

The file stores `version`, `limit`, and `audit`. The audit keeps the latest 100 rows. The default limit is 4. A saved limit is a whole number from 1 to 32.

The connector does not read this file. The commands are in [CHANGELOG.md](CHANGELOG.md).

## Identity seed

If `SURFACE_IDENTITY_SEED` is set to a non-blank value, it must be base64 of 32 bytes. `surface` derives its X25519 chat identity from those bytes. It does not read `surface-identity/` in that case.

If the variable is unset or blank, `surface` uses `surface-identity/<my-key>`. A missing file is created with 32 random bytes, mode 0600. The directory mode is 0700. The key argument must be one path segment.

## Peer pins

`surface` keeps `surface-peers/<my-key>/pins.json` in its working directory. The file mode is 0600. The directory mode is 0700. The connector does not read this file.

The file stores pinned peer public keys, local display labels, redirects, optional verified safety numbers with timestamps, optional pending key-change records, and optional `known_v3` public keys. `pins.json` stays version 1. A file without `known_v3` loads as an empty set. After a peer identity completes live `wire-v3` once, `surface` appends that public key to `known_v3` and later refuses classical `wire-v2` from or to that identity. Peers are identified by the unpadded base64url public key. Labels stay local to the client.

The first time a peer key or local label is seen, `surface` records that public key. A later lookup, connect, accept, or label bind that presents a different identity key does not overwrite the pin. The client prints both fingerprints, clears any verified safety number, stores the pending change, and waits for `trust`. While that pending change remains, the desk blocks message sends to the peer. `fingerprint` prints a short grouped hash of a public key. `safety` prints the 60-digit safety number. `verify` stores that number. `unverify` deletes the stored number.

## Shared-channel Delivery Service

The Delivery Service stays off unless the connector is started with `--channels` or `SURFACE_CHANNELS=1`. When it is on, the connector creates SQLite tables `ds_key_packages`, `ds_channels`, `ds_handshake`, and `ds_messages` at start. The same migration still runs on the first Delivery Service request. With channels disabled, those tables are not created.

`ds_key_packages` stores one MLS KeyPackage blob per identity public key. `ds_channels` stores the channel id, mode, epoch, owner public key, publisher list, and member list. Those membership fields are public routing metadata. `ds_handshake` stores Welcome, proposal, and Commit blobs. `ds_messages` stores application blobs.

Handshake and application `blob` columns hold MLS ciphertext or handshake messages. The connector inspects public MLS headers and public Commit proposals. It does not decrypt application plaintext. A blob that is not MLS ciphertext is rejected. Anyone who can read the database file can read the public membership metadata and the stored ciphertext. They cannot read channel plaintext from those blobs.

The default policy is paid-only. `SURFACE_CHANNELS_POLICY=open` admits any valid identity. `SURFACE_CHANNELS_ENTITLEMENTS_FILE` loads paid or enterprise grants.

## Local channel store

`surface` writes `surface-channels/<my-key>/store.json`. The file mode is 0600. The directory mode is 0700. The connector does not read this file.

The file stores the unused local KeyPackage and its private keys, each joined channel's MLS group state, the local display label, handshake and message cursors, seen message ids, and decrypted lines already opened on this client. Anyone who can read this file can use those private keys and read the stored lines.

## Federation

Federation stays off unless `--federation` or `SURFACE_FEDERATION=1` is set. When it is on, the connector keeps a long-term Ed25519 key. The key comes from `SURFACE_FEDERATION_KEY`, `SURFACE_FEDERATION_KEY_FILE`, or `federation.key` in the data directory. The file mode is 0600. The public half is sent as `X-Surface-Fed-Key`. The origin URL is `--federation-origin` or `SURFACE_FEDERATION_ORIGIN`.

`/fed/v1/` requests carry `X-Surface-Fed-Version`, `X-Surface-Fed-Origin`, `X-Surface-Fed-Key`, `X-Surface-Fed-Timestamp`, and `X-Surface-Fed-Sig`. The signature covers the version, method, path, timestamp, and body SHA-256. A timestamp outside ±60 seconds is rejected. `SURFACE_FEDERATION_ALLOW` lists allowed origins and optional `origin=pubkey` pins. `SURFACE_FEDERATION_BLOCK` lists blocked origins. The connector checks those lists before any outbound federation request. A refused origin returns 403 and is not contacted. Outbound dials refuse loopback, private, link-local, and metadata addresses unless `--federation-allow-private` or `SURFACE_FEDERATION_ALLOW_PRIVATE=1` is set. Federation ignores `HTTP_PROXY`, `HTTPS_PROXY`, and other proxy environment variables.

A federated lookup returns the peer listen address, presence, identity key, and published prekey bundle. The local connector returns 502 when the remote key or identity does not match the requested pubkey. An incoming federated connect stores the same pending-request fields as a local request, plus `from_origin`. The originating connector stores `remote_origin` and `remote_id` on its copy of the request. ICE credentials and candidates stay in process memory and are relayed between the two connectors. The connectors do not store chat plaintext.

Federated routes use a separate rate limiter keyed by source network and remote identity. That limiter does not share counters with local source or identity allowances.

`surface` treats a remote connector as untrusted for identity. The pubkey in `<pubkey>@<connector-url>` is the identity that is pinned. A lookup whose returned identity key differs is refused. `SURFACE_REFUSE_UNKNOWN_NETWORKS` and `SURFACE_ALLOWED_NETWORKS` control whether incoming requests from other origins are shown.

## Pairwise group frames

A pairwise group fans each line out once per remote member over that member's existing 1:1 session. Membership is capped at 32. Add, remove, and leave frames carry an ed25519 signature. Those frames travel on the live 1:1 path. The connector does not store group membership, group lines, or group control frames. `surface` does not write a group file.

## Connector token

The connector reads secrets from the environment at startup.

The required variables are `SURFACE_TURSO_URL`, `SURFACE_TURSO_TOKEN`, and `SURFACE_ENCRYPTION_KEY`. `SURFACE_ENCRYPTION_KEY` is base64 of 32 bytes. `SURFACE_TURSO_TOKEN` is required even when `SURFACE_TURSO_URL` is a `file:` database. The optional variables are `SURFACE_CONNECTOR_TOKEN`, `SURFACE_REDIS_ADDR`, `SURFACE_REDIS_PASSWORD`, and `SURFACE_FEDERATION_KEY`. Each of these names also accepts a `_FILE` variant whose value is a path; the file contents are trimmed. `SURFACE_REDIS` is `on` or `off` and is not a secret.

A missing required secret fails startup. The error names the variable and does not print the value.

`SURFACE_CONNECTOR_TOKEN` is an optional network-join token. When it is set, `surface` sends that value as `Authorization: Bearer`, and every route except `GET /health` requires a match. When it is unset or empty, the connector runs as an open public network and does not require a join token. `GET /health` returns a body that starts with `ok` and does not check the token.

User actions still require a short-lived per-identity session token in `X-Surface-Session`. The client obtains that token from `POST /auth/challenge` and `POST /auth/verify`. Tokens last 5 minutes. After half that life the connector returns a fresh token in `Surface-Session-Token` and `Surface-Session-Expires`. The previous token stays valid for 30 seconds, then is refused. When the rotation book is full, the current token stays accepted with no new token header until it expires. The verify proof is an HMAC under a key derived from X25519 of the client identity and the server ephemeral key. A missing, wrong, replayed, or expired proof is `403 Forbidden` and does not change the peer row. Only the holder of key `K` can create or update `K`.

`GET /pending` lists requests only for the session identity. `POST /connect` requires the caller key to match that identity. Only the request target may accept or reject. `GET /requests/{id}` and ICE signaling routes are limited to the two request parties. A different identity receives `403 Forbidden`.

The connector does not register or resolve unique display names. A client may keep a local label. Peers are reached by public key.

## Dev stack values

The dev compose file writes these values for the local stack only.

`SURFACE_CONNECTOR_TOKEN` is `dev`. `SURFACE_TURSO_TOKEN` is `dev`. `SURFACE_TURSO_URL` is `file:/app/data/surface.db`. `SURFACE_REDIS` is `on`. `SURFACE_REDIS_ADDR` is `cache:6379`. `SURFACE_REDIS_PASSWORD` is `dev-redis`. `SURFACE_ENCRYPTION_KEY` is `ZGV2LXN1cmZhY2Uta2V5LWRldi1zdXJmYWNlLWtleSE=`, which decodes to 32 bytes.

Do not use the dev token on a reachable connector.

## Logs and traces

`surface` and the connector write JSON slog to stdout. Logged fields include `service`, `addr`, `err`, `endpoint`, `op`, `class`, and `count`. Treat stdout as sensitive.

If `OTEL_STDOUT` is `1`, spans go to stdout and the OTLP exporter is not started. Otherwise traces stay off until `OTEL_EXPORTER_OTLP_ENDPOINT` is set. The value must be an `http://` or `https://` URL with a host. A bare `host:port` is refused at startup. The connector flag is `--trace-endpoint`. An `http://` URL uses an insecure client. An `https://` URL uses TLS. Connector route spans record the route template and the HTTP status.

## Chat lines

The connector does not store chat plaintext.

A live chat still uses `session.Seal`. That seals each line with AES-GCM. The message key comes from `chainStep`. The frame header is authenticated as GCM additional data. A hybrid live session uses HKDF labels `surface-chain-dialer-v3`, `surface-chain-listener-v3`, and `surface-resume-v3`, and handshake, resume, and chat frames carry wire version 3. A classical fallback session keeps the `wire-v2` labels and version byte.

An offline line uses the Double Ratchet after X3DH or hybrid PQXDH. The connector stores only the sealed mailbox blob.

## ICE signaling

After a request is accepted, each party may `POST /requests/{id}/ice` and `GET /requests/{id}/ice`. The connector stores that party's ICE username fragment, password, and candidates in process memory. A third identity receives `403 Forbidden`. The store is bounded (64 candidates, short token lengths) and expires with a TTL no longer than two minutes or the request lifetime. Request expiry drops the signaling row. The connector does not store chat lines.

## TURN relay

`cmd/relay` is a `pion/turn/v5` server. The connector issues short-lived TURN REST credentials on `POST /relay/credentials` when issuance is configured. Credentials last 10 minutes. The username is `<unix_expiry>:<pubkey>`. Paid policy admits only an active paid or enterprise entitlement. Open policy admits any valid identity. An unentitled caller receives `403` and `surface` continues with ICE host or STUN candidates.

The relay authenticates allocations and counts relayed payload bytes per identity. Default paid quota is 10 GiB. Default enterprise quota is 100 GiB. A quota of 0 or less is unlimited. `SURFACE_RELAY_DEFAULT_QUOTA_BYTES` overrides those defaults when it is positive. By default the relay refuses peer permissions to loopback, unspecified, link-local, private, CGNAT, multicast, and broadcast addresses. `--allow-private-peers` or `SURFACE_RELAY_ALLOW_PRIVATE_PEERS` opts in for lab or LAN deployments. The relay does not store packet content. `surface` seals each ICE frame with a key derived from the request handshake key, so the relayed payload does not contain the request id, a local display name, or chat text. TURN REST usernames still include the identity public key. Byte accounting stores counts only.

`--relay` or `SURFACE_RELAY` may name a self-hosted TURN URL. `SURFACE_RELAY_USERNAME` and `SURFACE_RELAY_PASSWORD` supply static credentials for that server.
