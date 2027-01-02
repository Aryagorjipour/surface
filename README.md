# Surface

Surface is terminal chat. Each person runs `surface`. A connector introduces the peers. The connector does not carry the chat.

In v0.7.3, a peer is the unpadded base64url X25519 public key. Display labels stay on the client. The peers try a direct WebSocket, then ICE (`pion/ice/v4`) using authenticated connector signaling. ICE can use host candidates, STUN, or a TURN relay (`pion/turn/v5`, `cmd/relay`). Paid identities receive short-lived TURN credentials from `POST /relay/credentials`. An unentitled identity still connects with ICE direct or STUN. A self-hosted TURN URL can be set with `--relay` or `SURFACE_RELAY`.

## Status

The release is [v0.7.3](https://github.com/Aryagorjipour/surface/releases/tag/v0.7.3), The Hybrid Wire, Kept Alive, published on 2027-01-02. v0.7.3 is licensed under GNU AGPL-3.0. A commercial license option is in [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md). v0.4.0 and earlier tags remain MIT-licensed.

Two people can chat in a terminal after the connector introduces them. One `surface` can keep several direct chats open. The limit commands are in [CHANGELOG.md](CHANGELOG.md). ICE is the fallback when a direct socket is unreachable. The TURN relay is optional. The mailbox stays off unless `SURFACE_MAILBOX` is a positive duration on the connector and on `surface`.

A live chat offers hybrid `wire-v3` (`X25519 + ML-KEM-1024`) first. Fallback to classical `wire-v2` happens only when the carrier closes or the attempt times out before any `wire-v3` reply arrives. A received `wire-v3` reply that fails is refused and is not retried as `wire-v2`. After a peer identity completes `wire-v3` once, later `wire-v2` from or to that identity is refused. `--live-pq-only` or `SURFACE_LIVE_PQ_ONLY` (`1`, `true`, or `t`) refuses classical `wire-v2`. That setting is independent of `SURFACE_ALLOW_CLASSIC_FALLBACK`. Offline start is separate. `start <key> <text>` fetches the peer prekey bundle, runs hybrid PQXDH (`X25519 + ML-KEM-1024`), and leaves the first Double Ratchet message in the mailbox. Follow-up offline lines use that ratchet. Default offline start requires a signed ML-KEM-1024 prekey. A classic-only bundle fails unless `SURFACE_ALLOW_CLASSIC_FALLBACK` is `1`, `true`, or `t`. Fallback prints a visible warning.

`pkg/conv` can fan a line out over existing live 1:1 sessions as a pairwise group of at most 32 members. Those live sessions use the same `wire-v3` or `wire-v2` handshake as 1:1 chat. Membership changes are ed25519-signed. Shared MLS group chats and one-way broadcast channels are separate. They stay off unless the connector is started with `--channels` or `SURFACE_CHANNELS=1`. The default channel policy is paid-only, matching the relay. `SURFACE_CHANNELS_POLICY=open` admits any valid identity. 1:1 chat never uses MLS.

On `surface`, `channel keypackage` publishes an MLS KeyPackage. `channel create group <id> [label]` or `channel create broadcast <id> [label]` starts a channel. `channel invite <id> <key>` adds a member. The invitee runs `channel sync <id>` to join from the Welcome. `channel send <id> <text>` and `channel read <id>` exchange lines. `channel list` and `channel info <id>` show local channels and members or roles. Admins use `channel remove`, `channel promote`, and `channel demote`. The same verbs work in the desk compose line, from the Channels list, and as one-shot commands: `surface channel <connector-url> <my-key> <verb> ...`. A broadcast subscriber can read the channel and can enter only `:` or `/` commands.

The MLS library `github.com/thomas-vilte/mls-go` is currently unaudited. Passing RFC 9420 vectors is not a substitute for an external audit. Shared MLS channels use classical RFC 9420 suite 1. The per-path cryptographic limits are in [Limits](#limits).

`pkg/session`, `pkg/conv`, `pkg/mls`, and `pkg/connectorclient` are the first public `v0.x` Go core packages. Those `v0.x` APIs may still evolve before `v1.0`.

The second `surface` argument is a local identity file name. The connector identity is the public key derived from that seed. After start, `lookup` of that local name prints this client's public key. `lookup` and `connect` take a peer public key, a local label bound with `label`, or a remote address `<pubkey>@<connector-url>`. `fingerprint` prints a short hash of a public key. `safety` prints the 60-digit safety number for a peer. `verify` records that safety number locally. `unverify` clears that record. `surface` pins a peer key on first use in `surface-peers/<my-key>/pins.json`. A changed key keeps the old pin until `trust` and clears any stored safety-number verification. The desk header and peer rows show the conversation crypto mode and a verification badge (`✓` verified, `?` unverified, `!` key changed). A hybrid live chat shows `wire-v3`. A classical live fallback shows `wire-v2`. Async start shows `PQXDH` hybrid start with a classical ratchet. Classic fallback shows `X3DH`. Shared MLS channels show `MLS-classical`. While a key change is pending, message sends to that peer are blocked and the compose draft is kept. `trust` accepts the new key as unverified; compare safety numbers and run `verify` separately. In the desk, `Esc` leaves compose and keeps the draft; `Ctrl+U` clears compose. The left pane lists Lobby, Peers, and Channels. First-run Lobby shows the full public key and starter actions `1`, `2`, and `3`, which prefill a command without sending it. `?` from a navigation pane and `F1` from any focus open help. In compose, `?` inserts a question mark. `F2` opens details. `NO_COLOR` drops color. `SURFACE_ASCII=1` uses ASCII UI glyphs.

Each caller proves possession of its identity key on `POST /auth/challenge` and `POST /auth/verify`, then sends a short-lived session token in `X-Surface-Session`. Tokens last 5 minutes and rotate after half that life. When the rotation book is full, the current token stays accepted until it expires. The connector may also require an optional network-join token in `SURFACE_CONNECTOR_TOKEN`. When that token is unset, the connector runs as an open public network and still requires the session token. This repository does not publish a connector address. You get the URL, and the join token when one is set, from the operator.

Run a matching v0.7.3 connector and v0.7.3 `surface` together. Offline hybrid start needs published ML-KEM-1024 prekeys.

The connector speaks cleartext unless `--tls-cert` and `--tls-key` are both set. A non-loopback listen, including `0.0.0.0`, without those flags is refused unless `--insecure` or `SURFACE_INSECURE` is set. Loopback listens stay available for local dev. A direct socket uses `ws` unless you set `--direct-cert` and `--direct-key`. With both set, the socket uses `wss`. The same non-loopback rule applies to that listen address. The direct listener closes a connection that does not finish request headers within 5 seconds. After upgrade, a peer that does not complete the session handshake within 15 seconds is closed. That handshake budget applies only while waiting on the peer's frames. Every accepted and dialed WebSocket pings every 30 seconds with a 10 second pong budget, and each write has a 10 second budget. A live chat with no user messages stays open. Traces stay off until `--trace-endpoint` or `OTEL_EXPORTER_OTLP_ENDPOINT` is set. The value must be an `http://` or `https://` URL with a host. A bare `host:port` is refused at startup. Do not put a cleartext connector on a public address. The network can read peer addresses, peer keys, and the connector token.

The supported connector topology is a single node. Peers live in SQLite or libSQL. Pending connect requests, ICE signaling, published prekey bundles, and the rate limiter stay in that process. Redis is optional. When it is on, pending requests survive a connector restart, the connector keeps a peer cache, and published prekey bundles survive a restart. Leave the Redis address empty, or set `SURFACE_REDIS=off`, to run without Redis. Set a Redis address, including `redis:6379`, to enable it. `SURFACE_REDIS=on` requires that address. Chat sessions never traverse the connector. Long-lived connection continuity, reconnect, and resume belong to the client and `pkg/session` resume.

Federation between self-hosted connectors stays off unless `--federation` or `SURFACE_FEDERATION=1` is set. Each federating connector needs `--federation-origin` or `SURFACE_FEDERATION_ORIGIN`, and a long-term Ed25519 key from `SURFACE_FEDERATION_KEY`, `SURFACE_FEDERATION_KEY_FILE`, or an auto-generated `federation.key` in the data directory. Connector-to-connector calls use `/fed/v1/` and signed headers. Inbound `/fed/v1/` requests are capped per source host before the body is read or the signature is checked. `SURFACE_FEDERATION_ALLOW` lists allowed origins, optionally pinned as `origin=pubkey`. `SURFACE_FEDERATION_BLOCK` lists blocked origins. The connector enforces those lists before any outbound federation request and returns 403 for a refused origin. Outbound dials also refuse loopback, private, link-local, and metadata addresses unless `--federation-allow-private` or `SURFACE_FEDERATION_ALLOW_PRIVATE=1` is set. Federation ignores `HTTP_PROXY`, `HTTPS_PROXY`, and other proxy environment variables. A client looks up and connects to a remote peer as `<pubkey>@<connector-url>`. The local connector forwards that introduction so the client IP is not sent to the remote operator. The local connector returns 502 when a remote lookup or prekey response does not bind the returned key and identity to the requested pubkey. The client also refuses a lookup whose returned identity key does not match the pubkey in the address. `SURFACE_REFUSE_UNKNOWN_NETWORKS=1` or `--refuse-unknown-networks` rejects incoming requests from origins that are not in `SURFACE_ALLOWED_NETWORKS`. Chat stays end-to-end encrypted on the direct path.

The TURN relay is optional. It records relayed byte counts and never stores chat content. By default it refuses relay peers on loopback, private, link-local, CGNAT, multicast, and broadcast addresses. Lab or LAN deployments can set `--allow-private-peers` or `SURFACE_RELAY_ALLOW_PRIVATE_PEERS`. Stored fields are in [DATA.md](DATA.md). The run book is [deployments/README.md](deployments/README.md). The release notes are in [CHANGELOG.md](CHANGELOG.md). Cryptography notes are in [SECURITY.md](SECURITY.md). The license is [AGPL-3.0](LICENSE).

## Limits

Hybrid post-quantum protection (`ML-KEM-1024`) covers the live 1:1 `wire-v3` handshake, default offline `start`, and the hybrid mailbox wrap. Pairwise groups of at most 32 members fan out over those live sessions, so a hybrid live handshake covers that fan-out. Shared MLS group and broadcast channels use classical RFC 9420 suite 1. After a hybrid start, the Double Ratchet stays classical X25519. Identity and prekey signatures stay Ed25519. The outer mailbox seal also stays classical X25519. Live `wire-v2` fallback stays classical. On first contact, a close or timeout before any `wire-v3` reply can force that fallback; the classical badge, the known-v3 pin, and `--live-pq-only` are the mitigations.

The full per-path matrix is in [SECURITY.md](SECURITY.md). Bundle-size and handshake-latency numbers for the async hybrid path are in [docs/reviews/s10-pq-measurements.md](docs/reviews/s10-pq-measurements.md): a prekey bundle with one one-time prekey grows from `200 B` to `1,836 B`, and the median handshake delta is `+0.13 ms`. Live handshake sizes are in [docs/reviews/s15-wire-v3-bench.md](docs/reviews/s15-wire-v3-bench.md). MLS suite 1 stays classical. Post-quantum MLS remains a separate tracking item in [docs/reviews/s15-pq-mls-tracking.md](docs/reviews/s15-pq-mls-tracking.md).

A live session keeps opened-frame hashes for the last 1024 sequences and refuses an older replay. The connector rate limiter drops idle source and key entries after 60 seconds and holds at most 4096 ids in each map. When a map is full, the oldest id that is not currently at or over its allowance is evicted and the new id is admitted. If every entry is at or over its allowance, the new id is refused. IPv6 sources share one bucket per `/64`.

## Run

The dev stack, stage, and production steps are in [deployments/README.md](deployments/README.md). `just help` prints the same guide.

## Use a connector

The operator gives you the connector URL, and the join token when one is set. Run a v0.7.3 release binary. The steps are in [deployments/README.md](deployments/README.md).

```sh
export SURFACE_CONNECTOR_TOKEN=<token>
./surface_v0.7.3_linux_amd64 <connector-url> <my-key> <listen-addr>
```

Omit `SURFACE_CONNECTOR_TOKEN` when the operator left the join token unset. `<my-key>` is the local identity file name. It is one path segment. It is not the connector peer key.

The listen address is the address the other peer dials. The default is `127.0.0.1:9001`. Use that when both clients are on one machine. A person on another machine needs an address that machine can reach.

`just surface` is a dev client only. It talks to the connector on this machine and uses the local-stack token. There is no stage client and no production client. The command is in [deployments/README.md](deployments/README.md).

## Publish a release

The latest release is [v0.7.3](https://github.com/Aryagorjipour/surface/releases/tag/v0.7.3).

Push a tag that matches `vMAJOR.MINOR.PATCH`.
The tag has no leading zeros and no pre-release suffix.
The release workflow then builds `connector` and `surface`, writes `SHA256SUMS`, attests SLSA provenance, and uploads the GitHub release.
A second run for the same tag replaces the uploaded files.
The workflow pushes `ghcr.io/aryagorjipour/surface-connector` with the git tag and with `latest`.
For this release the image is `ghcr.io/aryagorjipour/surface-connector:v0.7.3`.
This workflow does not sign the connector container image.
This workflow does not publish a `relay` binary. Build `cmd/relay` from source when you run a TURN relay.

The binaries cover `linux_amd64`, `linux_arm64`, `darwin_amd64`, `darwin_arm64`, and `windows_amd64`.
Windows file names end in `.exe`.
A file name looks like `surface_v0.7.3_linux_amd64`.

## Verify a release

Download one binary and `SHA256SUMS` from the GitHub release for that tag.
In the directory that contains both files, check the digest and the signed provenance.

```sh
sha256sum -c SHA256SUMS
gh attestation verify surface_v0.7.3_linux_amd64 --repo Aryagorjipour/surface
```

`sha256sum -c` compares the file with `SHA256SUMS`.
`gh attestation verify` checks the SLSA provenance attestation from the release workflow.
Use the file name you downloaded.
The checksum file is GNU `sha256sum` format.
macOS and Windows may still warn before you open the program.
Their check is separate from the attestation.

## License

v0.7.3 is licensed under the GNU Affero General Public License v3.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). A commercial license option is available; see [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md). v0.4.0 and earlier tags remain MIT-licensed.

## Other pages

- [Run a connector](deployments/README.md)
- [What v0.7.3 stores](DATA.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Security](SECURITY.md)
- [Limits](#limits)
- [Post-quantum measurements](docs/reviews/s10-pq-measurements.md)
- [Live wire-v3 measurements](docs/reviews/s15-wire-v3-bench.md)
- [Post-quantum MLS tracking](docs/reviews/s15-pq-mls-tracking.md)
- [AGPL-3.0 license](LICENSE)
- [NOTICE](NOTICE)
- [Commercial license](LICENSE-COMMERCIAL.md)
- [Contributor License Agreement](CLA.md)
