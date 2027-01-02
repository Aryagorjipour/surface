# Deployment

Start Surface with `just`, from the repository root. `just help` is the
guide. `just` prints the same text. This page is the same set of steps.

Install [just](https://github.com/casey/just) 1.58.0 or a newer 1.x.
Docker is required for every server recipe. Go is required for the dev
client. The client recipe uses `go run` and does not build a `surface`
binary.

## Dev server

```sh
just server-dev
```

Working directory for the stack is `deployments/`. The recipe runs
`docker compose up` and reads `deployments/docker-compose.yml` only.
That starts the Connector and the cache, with the local-stack secrets
in the compose environment. The Connector listens on TCP port 8080. The
process listens for punch on UDP port 8081. Compose publishes
`8081:8081/udp`. This local stack sets `SURFACE_REDIS=on` and
`SURFACE_REDIS_ADDR=cache:6379`, so Redis is enabled for that stack.
`GET /health` answers `ok` when it is up, and the compose
healthcheck runs `connector --ready`.

The connector process listens on `:8080` inside the container, which is
not a loopback address. This local stack sets `SURFACE_INSECURE` so that
cleartext bind is allowed. That setting is for this local stack only.

The dev token and the dev encryption key are for this local stack only.
Do not use them for stage or production. Stage and production recipes
refuse those values before a container starts.

This stack sets the source allowance to 240. Two Surfaces on one machine
share one source. Their pending polls, heartbeats, lookup, connect, and
accept fit in 240. The Connector default outside this stack stays 60.
On that default, those two Surfaces receive `too many requests`. Raise
`SURFACE_SOURCE_ALLOWANCE` for an environment where peers share a source.

Stop the stack with Ctrl+C.

## Dev client

In another terminal, after the Connector is listening:

```sh
just surface alice
just surface bob 127.0.0.1:9002
```

`just surface` runs `go run ./cmd/surface` against
`http://127.0.0.1:8080`. The local identity file name is required.
`alice` and `bob` in the example are those local names. They are not
connector usernames. The listen address defaults to `127.0.0.1:9001`.
The recipe passes the documented local-stack connector token. It does
not build or run a `surface` binary. There is no stage client and no
production client.

The connector peer key is the unpadded base64url X25519 public key.
After start, `lookup alice` on the first client prints that client's
public key. `lookup bob` on the second client does the same. Share
those 43-character keys out of band. `fingerprint` prints a short hash
of this client's key. `fingerprint <key>` prints the hash of another
public key. On the caller: `lookup <key>`, then `connect <key>`. A
local label bound with `label <name> <key>` also works in those
commands. On the other side: `accept` and the printed id. `trust
<name>` accepts a changed pin after a key-change warning. `/quit`
leaves the chat. `quit` exits.

When stdin is a terminal, Surface opens a keyboard UI instead of the
line prompt. The left pane lists Lobby, Peers, and Channels. The right
pane is the active view. Tab moves among the list, the scrollback, and
the compose line. In the list, `j` and `k` move, Enter opens the
selected row, `a` accepts the selected request, and `r` rejects it.
`l` focuses the compose line, which still takes the same commands.
In chat, Enter sends the line and `/quit` leaves a live chat. `Esc`
returns to the list and keeps the compose draft. `Ctrl+U` clears the
compose line. `q` quits from Lobby. `?` from a navigation pane and `F1`
from any focus open help. In compose, `?` inserts a question mark. `F2`
opens details. First-run Lobby shows the full public key and starter
actions `1`, `2`, and `3`, which prefill a command without sending it.
A pipe keeps the line commands. The desk header shows the conversation
crypto mode and whether the safety number is verified. A hybrid live
chat shows `wire-v3`. A classical live fallback shows `wire-v2`. Async
start shows hybrid `PQXDH` with a classical ratchet. Shared MLS channels
show `MLS-classical`. A pending key change
blocks sends until `trust`. `NO_COLOR` drops color. `SURFACE_ASCII=1`
uses ASCII UI glyphs. A broadcast subscriber can enter only `:` or `/`
commands.

## Stage and production

```sh
just server-stage
just server-production
```

Both recipes build the image from `deployments/Dockerfile.connector`
and run that image. They publish TCP 8080 and UDP 8081. The process
listens for punch on UDP `:8081`. They refuse the local-stack token,
Turso token, Redis password, and encryption key before a container
starts. They do not create a `staging` or `production` git branch.

Each recipe reads `SURFACE_TURSO_URL`, `SURFACE_TURSO_TOKEN`, and
`SURFACE_ENCRYPTION_KEY` from the environment. Each of those names may
instead be set as `NAME_FILE`, whose value is a path the Connector can
read. `SURFACE_CONNECTOR_TOKEN` is an optional network-join token.
`SURFACE_REDIS` is `on` or `off`. `SURFACE_REDIS_ADDR` and
`SURFACE_REDIS_PASSWORD` are optional and use the same `_FILE` form.

If a required variable is missing, empty, or whitespace, the recipe
exits non-zero before a container starts. The message names the
variable and does not print the value.

If `SURFACE_CONNECTOR_TOKEN` is set to `dev`, `SURFACE_TURSO_TOKEN` is
`dev`, `SURFACE_REDIS_PASSWORD` is `dev-redis`, or
`SURFACE_ENCRYPTION_KEY` is the local-stack key, the recipe exits
non-zero before a container starts. The message names the variable and
does not print the value. The same check applies to a `*_FILE` value.
An omitted join token leaves the connector in open public mode.

The public-network rate-limit defaults are 60 requests per source host
and 60 requests per identity key in a 60 second window. Those limits
cover auth, registration, lookup, and punch. Idle source and key
entries leave the limiter maps after that window. Each map holds at
most 4096 ids. When a map is full, the oldest id that is not currently
at or over its allowance is evicted and the new id is admitted. If
every entry is at or over its allowance, the new id is refused. IPv6
sources share one bucket per `/64`.

```sh
export SURFACE_TURSO_URL=libsql://example
export SURFACE_TURSO_TOKEN=...
export SURFACE_ENCRYPTION_KEY=...
export SURFACE_CONNECTOR_TOKEN=...
just server-stage
```

Do not put the secrets in the command line. The recipe forwards the
variables into the container without printing them.

`server-dev` already binds 8080 and 8081. Starting stage or production
while that stack is up fails on the port and leaves the dev stack
running. Stop `server-dev` first.

Ctrl+C stops the container. The recipe removes it on exit.

## Run a connector for other people

Use this when people on other machines will use the connector this
machine starts.

Set the connector secrets in the environment before you start.

Set these required variables:

- `SURFACE_TURSO_URL`
- `SURFACE_TURSO_TOKEN`
- `SURFACE_ENCRYPTION_KEY` as base64 of 32 bytes

Each of those names also accepts a `_FILE` variant. `SURFACE_TURSO_TOKEN`
is required even when the URL is a `file:` database.
`SURFACE_CONNECTOR_TOKEN` is an optional join token. Leave it unset for
an open public network.

The supported connector topology is a single node. Peers live in
SQLite or libSQL. A local `file:` database is mode 0600. Pending
connect requests, ICE signaling, and the rate limiter stay in that
process.

Traces stay off until `--trace-endpoint` or
`OTEL_EXPORTER_OTLP_ENDPOINT` is set. The value must be an `http://`
or `https://` URL with a host. A bare `host:port` is refused at
startup.

Redis is optional. It keeps pending connect requests across a connector
restart and holds a peer cache. Leave `SURFACE_REDIS_ADDR` empty, or
set `SURFACE_REDIS=off`, to run without Redis. `SURFACE_REDIS=off`
disables Redis even when an address is set. Set a Redis address,
including `redis:6379`, to enable Redis. `SURFACE_REDIS=on` requires a
non-empty address. When `SURFACE_REDIS` is unset, a non-empty address
enables Redis. An enabled address requires `SURFACE_REDIS_PASSWORD`.

Chat sessions never traverse the connector. Long-lived connection
continuity, reconnect, and resume are a client and transport concern
(`pkg/session` resume).

Do not copy the local-stack token or encryption key.
[DATA.md](../DATA.md) lists those values.

Set the required variables as the stage and production section
describes. Then run `just server-production`. `just server-stage` uses
the same Dockerfile, ports, and flags.

The recipe builds `deployments/Dockerfile.connector`. The build stage
uses `golang:1.27.5-alpine`. The recipe requires the three
`SURFACE_*` secrets above. It sets `SURFACE_PUNCH_ADDR=:8081`. It
publishes 8080 and 8081 with
`-p 8080:8080 -p 8081:8081/udp`.

Punch on UDP 8081 remains published for older clients. Current
`surface` uses ICE after a failed direct socket. Two people who cannot
dial each other's listen address can still connect with ICE host or
STUN candidates, or through `cmd/relay` when both identities are
entitled. `--relay` or `SURFACE_RELAY` may point at a self-hosted TURN
URL. This recipe does not run a relay. The just recipes also do not
forward `SURFACE_RELAY_SECRET` or `SURFACE_RELAY_URLS`. Credential
issuance stays off unless the connector process receives those
variables another way. See [Run a TURN relay](#run-a-turn-relay).

The connector default listen is `:8080`, which is not loopback. Without
TLS the process refuses to start unless `SURFACE_INSECURE` is `1` or
`true`. The recipe forwards `SURFACE_INSECURE`, `SURFACE_TLS_CERT`, and
`SURFACE_TLS_KEY`. It does not mount TLS files. It does not create a
DNS name.

Do not put a cleartext connector on a public address. The network can
read peer addresses, peer keys, and the connector token.

When TLS is unset and `SURFACE_INSECURE` is set, tell guests to use
`http` on port 8080. Give them that URL and the join token when one is
set. `GET /health` on that URL returns a body that starts with `ok`. That
route does not use the token. When TLS is set, guests use `https`.

Tell each guest to pass a listen address the other peer can dial.
`127.0.0.1` works only for two clients on one machine. The guest
command is in [Point surface at a connector](#point-surface-at-a-connector).

`connector --ready` probes `http://127.0.0.1:8080/health` on the
connector machine. It uses `https` when a TLS certificate is set.
This recipe does not set a certificate.

## Run a TURN relay

The TURN relay is optional. Chat still works with a direct socket, or
with ICE host or STUN candidates, when no relay is configured.

The GitHub release publishes `connector` and `surface`. It does not
publish a `relay` binary. Build the relay from this repository:

```sh
go build -o bin/relay ./cmd/relay
```

`SURFACE_RELAY_PUBLIC_IP` and `SURFACE_RELAY_SECRET` are required.
The default listen is UDP `127.0.0.1:3478`. `--listen-tcp` is unset
unless you set it. The default realm is `surface`. The default policy
is `paid`. `--policy open` admits any valid identity. By default the
relay refuses `CreatePermission` and `ChannelBind` to loopback,
unspecified, `0.0.0.0/8`, link-local, RFC1918, IPv6 unique-local,
site-local `fec0::/10`, CGNAT `100.64.0.0/10`, multicast, reserved
`240.0.0.0/4`, IETF `192.0.0.0/24`, benchmarking `198.18.0.0/15`,
and the relay's own public and listen addresses. IPv4-mapped
addresses and IPv6 forms that embed IPv4 (NAT64, 6to4, and
IPv4-compatible) use the same IPv4 rules. `--allow-private-peers` or
`SURFACE_RELAY_ALLOW_PRIVATE_PEERS` (`1`, `true`, or `t`) lifts only
the loopback, private, link-local, CGNAT, and self refusals for lab
or LAN deployments. Multicast, broadcast, unspecified, and reserved
peers stay refused. `--help` prints the flags.

```sh
export SURFACE_RELAY_PUBLIC_IP=203.0.113.10
export SURFACE_RELAY_SECRET=...
./bin/relay --listen 0.0.0.0:3478
```

Do not put the shared secret on the command line.

The connector issues short-lived TURN REST credentials only when both
`SURFACE_RELAY_SECRET` and `SURFACE_RELAY_URLS` are set. The secret
must match the relay. `SURFACE_RELAY_URLS` is a comma-separated list of
TURN URLs that clients can reach. Optional connector variables are
`SURFACE_RELAY_REALM`, `SURFACE_RELAY_POLICY`,
`SURFACE_RELAY_ENTITLEMENTS_FILE`, and
`SURFACE_RELAY_DEFAULT_QUOTA_BYTES`. Paid policy needs an entitlements
file. Open policy does not.

The relay counts relayed payload bytes per identity and enforces the
byte quota. It does not store packet content. Relayed ICE frames are
sealed. A public relay should leave private-peer forwarding off.
[DATA.md](../DATA.md) lists the bytes on that path.

A client can also set `--relay` or `SURFACE_RELAY` to a self-hosted
TURN URL, with `SURFACE_RELAY_USERNAME` and `SURFACE_RELAY_PASSWORD`
when that server uses static credentials.

## Shared channels

Shared MLS group chats and one-way broadcast channels stay off unless
the connector is started with `--channels` or `SURFACE_CHANNELS`. True
values are `1`, `true`, `t`, and `on`, in any letter case. `0`,
`false`, `f`, `off`, and a blank value stay off. Any other value is
refused at startup.

The default channel policy is paid-only. `SURFACE_CHANNELS_POLICY=open`
admits any valid identity. `SURFACE_CHANNELS_ENTITLEMENTS_FILE` loads
paid or enterprise grants. Paid policy needs an entitlements file. Open
policy does not.

The just recipes do not forward `SURFACE_CHANNELS`,
`SURFACE_CHANNELS_POLICY`, or `SURFACE_CHANNELS_ENTITLEMENTS_FILE`.
The Delivery Service stays off unless the connector process receives
those variables another way. [DATA.md](../DATA.md) lists the stored
fields.

## Federation

Federation between self-hosted connectors stays off unless the
connector is started with `--federation` or `SURFACE_FEDERATION`. True
values match the channel flag. Each federating connector needs
`--federation-origin` or `SURFACE_FEDERATION_ORIGIN`. The origin is an
`http` or `https` URL with no path.

The connector keeps a long-term Ed25519 key. The key comes from
`SURFACE_FEDERATION_KEY`, `SURFACE_FEDERATION_KEY_FILE`, or an
auto-generated `federation.key` in the data directory. The file mode is
0600. `SURFACE_FEDERATION_ALLOW` lists allowed origins, optionally
pinned as `origin=pubkey`. `SURFACE_FEDERATION_BLOCK` lists blocked
origins. The connector enforces those lists on inbound `/fed/v1/`
requests and on outbound lookup, prekey, connect, and ICE calls.
Inbound `/fed/v1/` requests are also capped per source host, or per
IPv6 `/64`, before the body is read or the signature is checked.
A refused origin returns 403 and is not contacted. Connector-to-connector
calls use signed `/fed/v1/` headers and do not follow redirects.
Outbound dials refuse loopback, private, link-local, and metadata
addresses unless `--federation-allow-private` or
`SURFACE_FEDERATION_ALLOW_PRIVATE=1` is set. Federation ignores
`HTTP_PROXY`, `HTTPS_PROXY`, and other proxy environment variables.

A client looks up and connects to a remote peer as
`<pubkey>@<connector-url>`. `SURFACE_REFUSE_UNKNOWN_NETWORKS=1` or
`--refuse-unknown-networks` rejects incoming requests from origins that
are not in `SURFACE_ALLOWED_NETWORKS`. `--allowed-networks` sets the
same list.

The just recipes do not forward the federation variables. Federation
stays off unless the connector process receives those variables another
way. [DATA.md](../DATA.md) lists the stored fields.

## Point surface at a connector

Use this when an operator gave you a connector URL, and a join token when one is set.

Download the v0.7.3 `surface` binary for your machine. Check it with
[Verify a release](../README.md#verify-a-release).

Do not use `just surface` for that connector. `just surface` is a dev
client. It runs `go run ./cmd/surface` against `http://127.0.0.1:8080`
and defaults the token to `dev`.

```sh
export SURFACE_CONNECTOR_TOKEN=<token from the operator>
./surface_v0.7.3_linux_amd64 <connector-url> <my-key> <listen-addr>
```

Use the file name you downloaded. Windows names end in `.exe`.
`<my-key>` is the local identity file name. It is one path segment.

The listen address is the address the other peer dials. Use
`127.0.0.1:9001` when both clients are on one machine. That is the
default when you omit the listen address. A person on another machine
needs an address that machine can reach.

`SURFACE_CONNECTOR_TOKEN` is required only when the operator set a join token.

After the program starts, use the commands in the dev client section.
A terminal opens the keyboard UI. A pipe keeps the line commands.

Direct sockets stay cleartext unless you pass `--direct-cert` and
`--direct-key`. A non-loopback listen address without those flags is
refused unless you pass `--insecure` or set `SURFACE_INSECURE`. The
just recipes do not pass those flags. The default listen address is
loopback. The direct listener closes a connection that does not finish
request headers within 5 seconds. After upgrade, a peer that does not
complete the session handshake within 15 seconds is closed. That
handshake budget applies only while waiting on the peer's frames.
Every accepted and dialed WebSocket pings every 30 seconds with a
10 second pong budget, and each write has a 10 second budget. A live
chat with no user messages stays open.

## When these pages change

Update `justfile`, the `just help` text, the README run section, and
this file in the same change when any of these change:

- Connector or Surface invocation, including flags, environment names,
  config-file keys, defaults, the listen address, `GET /health`, or
  `connector --ready`
- Compose services, images, published ports, or the local-stack
  credential
- Which environment may use the dev token, or how Redis is enabled
  with `SURFACE_REDIS` and `SURFACE_REDIS_ADDR`
- Punch, relay, shared-channel, or federation settings a person must
  set in order to run, including `cmd/relay`, connector TURN credential
  issuance, `--channels` / `SURFACE_CHANNELS`, and `--federation` /
  `SURFACE_FEDERATION`
- The set of just recipes, their names, or their arguments

A change that does none of those leaves this file and the justfile
untouched.
