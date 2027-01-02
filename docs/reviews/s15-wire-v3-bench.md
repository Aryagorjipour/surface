# S15 wire-v3 live handshake measurements

Internal measurements for the live hybrid `X25519 + ML-KEM-1024` handshake.
These numbers are from one Linux amd64 runner and are not a performance SLA.
The method matches `docs/reviews/s10-pq-measurements.md`.

## Environment

- Go: `go1.27.5 linux/amd64`
- CPU: Intel Xeon, 4 hardware threads visible to the process
- Command: `go test -bench=BenchmarkWire -benchmem -count=3 ./pkg/session`
- Frame sizes were also read from `BenchmarkWireHandshakeSizes`, which builds
  offers with a 36-byte request id and a 43-character caller key.

## Handshake frame sizes

| Frame | wire-v2 | wire-v3 |
| --- | ---: | ---: |
| Offer | 149 B | 1,717 B |
| Reply | 66 B | 1,634 B |

The hybrid offer adds a 1,568-byte ML-KEM-1024 encapsulation key. The hybrid
reply adds a 1,568-byte ML-KEM-1024 ciphertext. Those sizes match the S15 RFC
table for a 36-byte request id and 43-character peer keys.

Worst-case offer uses `MaxIDChars` 64 and `MaxKeyChars` 128: wire-v3 offer
1,830 B. `MaxCarrierMessage` is 2,048 B, so that offer fits with 218 B margin.

ICE seal adds a 4-byte length, 12-byte nonce, and 16-byte tag. A typical sealed
wire-v3 offer is 1,749 B. The worst-case sealed offer is 1,862 B.

## Datagram fragments

Datagram carriers split a `wire-v3` sealed ICE frame or UDP session frame larger
than 1,200 B into two fragments. Each fragment is at most 1,200 B, including an
8-byte header. `wire-v2` frames of any size, and any frame that already fits in
1,200 B, stay byte-identical.

| Datagram | Bytes |
| --- | ---: |
| Typical sealed wire-v3 offer, fragment 0 | 1,200 |
| Typical sealed wire-v3 offer, fragment 1 | 565 |
| Typical wire-v3 UDP offer, fragment 0 | 1,200 |
| Typical wire-v3 UDP offer, fragment 1 | 533 |
| Typical sealed wire-v3 reply, fragment 0 | 1,200 |
| Typical sealed wire-v3 reply, fragment 1 | 482 |
| Worst-case sealed wire-v3 offer, fragment 0 | 1,200 |
| Worst-case sealed wire-v3 offer, fragment 1 | 678 |
| wire-v2 offer or reply | unchanged, under 1,200 |

1,200 B leaves room under the 1,280 B IPv6 minimum MTU after IPv6 and UDP
headers, and under the stock pion/turn 1,600 B read buffers after ChannelData.

## Handshake latency

Each iteration runs offer, accept, and finish for one live handshake.

| Benchmark | Run 1 | Run 2 | Run 3 | Bytes/op | Allocs/op |
| --- | ---: | ---: | ---: | ---: | ---: |
| `BenchmarkWireV2Handshake` | 252201 ns/op | 260273 ns/op | 269498 ns/op | 14289 | 204 |
| `BenchmarkWireV3Handshake` | 655800 ns/op | 574230 ns/op | 792079 ns/op | 96497 | 320 |

Median handshake times on this runner: wire-v2 260273 ns/op, wire-v3 655800 ns/op.
Hybrid handshake allocated more because of the 1,568-byte ML-KEM public key and
ciphertext.

## Carrier and MTU notes

| Path | Limit | Measured fit |
| --- | --- | --- |
| Direct WebSocket | default read limit 32,768 B | fits |
| ICE / UDP | `MaxCarrierMessage` = 2,048; datagrams ≤ 1,200 | hybrid frames fragment |
| ICE seal | sealed typical offer 1,749 B | two fragments, 1,200 B and 565 B |
| pion/ice v4.4.10 | `receiveMTU` 8,192 | fits |
| pion/turn v5.1.5 | default inbound MTU 1,600; allocation `rtpMTU` 1,600 | 1,200 B fragments fit |

IPv6 minimum MTU is 1,280 B. A 1,200 B fragment plus a 40 B IPv6 header and an
8 B UDP header is 1,248 B, so the fragment fits in one minimum-MTU packet.
