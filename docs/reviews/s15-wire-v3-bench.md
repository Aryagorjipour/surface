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
| ICE / UDP / relay adapter | `MaxCarrierMessage` = 2,048 | 1,830 B worst-case offer fits |
| ICE seal | sealed typical offer 1,749 B | fits the 2,048 B session-frame cap |
| pion/ice v4.4.10 | `receiveMTU` 8,192 | fits |
| pion/turn v5.1.5 | default inbound MTU 1,600; allocation `rtpMTU` 1,600 | sealed 1,749 B offer does not fit the stock 1,600 B reads |

This tree sets the Surface TURN server `InboundMTU` to 8,192 and vendors
`github.com/pion/turn/v5` v5.1.5 with allocation `rtpMTU` raised from 1,600 to
8,192. Without that change, a relay-only ICE handshake completed on wire-v2 and
stalled on wire-v3 because the sealed offer was dropped or truncated.

IPv6 minimum MTU is 1,280 B, so a 1,717 B offer and a 1,749 B sealed offer are
larger than one minimum-MTU packet. On this runner, IPv4 loopback, the VM
Ethernet path, and IPv6 loopback delivered 1,717 B, 1,749 B, 1,830 B, and
2,048 B UDP datagrams. Those deliveries used local reassembly. A path that
drops fragments, or a TURN hop that still reads 1,600 B, will not carry the
hybrid handshake until that hop accepts the sealed frame.
