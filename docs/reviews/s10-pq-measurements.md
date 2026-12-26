# S10-1 post-quantum measurements

Internal measurements for hybrid PQXDH and the hybrid HPKE mailbox seal.
These numbers are from one Linux amd64 runner and are not a performance SLA.

## Environment

- Go: `go1.27.5 linux/amd64`
- CPU: Intel Xeon, 4 hardware threads visible to the process
- Command: `go test -bench=BenchmarkPQ -benchmem -count=3 ./pkg/session`
- Bundle and envelope sizes were also read from a one-shot program that
  called `Bundle`, `InitiateX3DH`, `InitiatePQXDH`, `EncodeInitial`, and
  `SealMailboxHybrid`.

## Bundle sizes

Sizes count the published key material only: identity keys, signed
prekey id/key/signature, optional one-time prekey, and optional
ML-KEM-1024 prekey id/key/signature.

| Bundle | Bytes |
| --- | ---: |
| Classic, no one-time prekey | 164 |
| Classic, with one-time prekey | 200 |
| Hybrid PQ, no one-time prekey | 1800 |
| Hybrid PQ, with one-time prekey | 1836 |

The hybrid bundle adds a 4-byte `PQPreKeyID`, a 1568-byte ML-KEM-1024
encapsulation key, and a 64-byte Ed25519 signature (1636 bytes).

`BenchmarkPQBundleSizes` reported `164 classic-bundle-B` and
`1800 pq-bundle-B` for bundles without a one-time prekey.

## Initial-message envelope sizes

| Message | Encoded bytes | PQ ciphertext |
| --- | ---: | ---: |
| Classic `EncodeInitial` (v1), first plaintext `m` | 138 | 0 |
| Hybrid `EncodeInitial` (v2), first plaintext `m` | 1710 | 1568 |

The hybrid envelope adds `PQPreKeyID` and the 1568-byte ML-KEM-1024
ciphertext. The ML-KEM shared secret is not on the wire.

A hybrid mailbox public key is 32 + 1568 = 1600 bytes. Sealing the
12-byte line `offline-line` with AAD `drop` produced a 1645-byte blob.

## Handshake latency

Each handshake iteration runs initiation and response for one first
plaintext. Benchmarks did not publish one-time prekeys.

| Benchmark | Run 1 | Run 2 | Run 3 | Bytes/op | Allocs/op |
| --- | ---: | ---: | ---: | ---: | ---: |
| `BenchmarkPQClassicHandshake` | 1563904 ns/op | 1320338 ns/op | 1636024 ns/op | 19474 | 262 |
| `BenchmarkPQHybridHandshake` | 1689926 ns/op | 1680728 ns/op | 1796624 ns/op | 59202 | 276 |
| `BenchmarkPQMailboxSeal` | 621564 ns/op | 658522 ns/op | 795145 ns/op | 84760 | 372 |

Median handshake times on this runner: classic 1563904 ns/op, hybrid
1689926 ns/op. Hybrid handshake allocated more because of the 1568-byte
ML-KEM public key and ciphertext.

`BenchmarkPQMailboxSeal` times one `SealMailboxHybrid` plus
`OpenMailboxHybrid` of a short line.
