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
