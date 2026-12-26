# S07 MLS review

Internal review of the S07 shared-channel MLS core and Delivery Service.
This is not an external audit.

## Chosen library

- Library: `github.com/thomas-vilte/mls-go`
- Version: `v1.10.0`
- Cipher suite: `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (RFC 9420 suite 1)
- Go: 1.27.5, matching `go.mod`

`github.com/tmc/mls` and `github.com/emersion/go-mls` were compared and not
selected. `tmc/mls` is complete and passes working-group vectors, but secrets
are not zeroed. `emersion/go-mls` remains a work in progress and does not yet
cover the full group lifecycle needed here. `mls-go` implements suite 1, ships
the official MLS working-group test vectors, and documents prior interop with
mlspp and OpenMLS.

Post-quantum MLS suites are future work. S10 keeps classic Ed25519 identity
signatures.

## RFC 9420 vectors

Surface runs the official `mlswg/mls-implementations` vectors inside `go test`
for cipher suite 1:

- `crypto-basics.json`: DeriveSecret, ExpandWithLabel, SignWithLabel, HPKE round trip
- `key-schedule.json`: joiner, welcome, epoch secrets, and MLS-Exporter
- `secret-tree.json`: application and handshake keys and nonces
- `tree-math.json`: parent and root indexes
- `welcome.json`: KeyPackage and Welcome parse
- `transcript-hashes.json`: confirmed and interim transcript hashes
- `message-protection.json`: PublicMessage and PrivateMessage parse

A live Surface handshake also creates a three-member channel, joins a fourth
member from a Welcome, and removes a member so later messages cannot be
decrypted.

## Identity binding

MLS BasicCredential identity is the 32-byte S01/S09 X25519 public key. The MLS
leaf signature key is the S09 Ed25519 identity signing key. Join and add reject
credentials that are not a canonical Surface identity key.

## Known limitations

- Secret zeroing in Go is best-effort. `mls-go` overwrites sensitive slices, but
  the runtime may still copy key material.
- Application padding defaults to zero.
- The Delivery Service reads public MLS headers (group id, epoch, wire format)
  and public Commit proposals. It does not decrypt application plaintext.
- Broadcast posting is enforced on the client from the authenticated MLS sender
  and again on the Delivery Service from the S01 session identity.
- Concurrent commits for one epoch are serialized: the first accepted commit
  advances the stored epoch, and a later commit for that epoch is rejected as
  stale.

## Audit notice

The MLS implementation is unaudited until an external audit is funded. Passing
RFC 9420 vectors is evidence of interoperability, not a substitute for that
audit.

## Client and Delivery Service

`surface` talks to the connector `/ds/` routes for KeyPackages, channel
create/info, handshake blobs, and application ciphertext. Local MLS group
state, the unused KeyPackage, the display label, handshake and message
cursors, and decrypted lines live in `surface-channels/<my-key>/store.json`.
1:1 chat stays on the existing session path and never uses MLS.

## 250-member load

`BenchmarkMLSChannel250Members` creates a group, adds members until the
channel has 250 members in one commit, has every other member decrypt one
application message, then removes one member.

Command:

```
go test -bench=BenchmarkMLSChannel250Members -benchmem -run='^$' ./pkg/mls
```

Measured on this runner:

- Go: `go1.27.5 linux/amd64`
- CPU: Intel(R) Xeon(R) Processor, 4 hardware threads
- Result: `4827835850 ns/op` `2033905072 B/op` `11719820 allocs/op`

These numbers are from one Linux amd64 runner and are not a performance SLA.
The benchmark is not part of `go test ./...`.
