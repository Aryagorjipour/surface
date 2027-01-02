# Surface patch for pion/turn v5.1.5

This directory is `github.com/pion/turn/v5` v5.1.5 with one change:

- `internal/allocation/allocation.go`: allocation relay reads use `rtpMTU = 8192` instead of `1600`.

Stock pion/turn reads relayed datagrams into a 1,600-byte buffer. A sealed
wire-v3 offer is 1,749 bytes, so the stock allocation truncated or dropped the
hybrid handshake. Surface also sets TURN `InboundMTU` to 8,192 in
`internal/relay/server.go`.

The upstream license is unchanged and remains in `LICENSE`.
