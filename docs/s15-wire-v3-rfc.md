# S15 RFC: live hybrid wire-v3

Design for hybrid post-quantum key agreement on live 1:1 sessions.
This is a protocol RFC, not a review of landed code. Implementation
belongs in later v0.7.0 work. Live sessions on `main` still use
classical wire-v2.

Baseline: `main` at `c9d5f1e` (v0.6.0, The Honest Desk).

## Why this path

`docs/` currently holds only `docs/reviews/`. Those notes (`s07`,
`s09`, `s10`) record internal reviews of code that already landed.
This RFC is the M1 design that must be approved before handshake
code changes. It therefore lives at `docs/s15-wire-v3-rfc.md`, next
to that reviews directory, using the same `sNN` prefix. Later S15
measurement and MLS-tracking notes can still use `docs/reviews/`,
matching `docs/reviews/s10-pq-measurements.md`.

## Scope

In scope:

- Live 1:1 `pkg/session.Session` handshake, today wire-v2 with one
  ephemeral X25519 ECDH (`pkg/session/session.go`).
- Pairwise `pkg/conv.Group` (at most 32 members). Each line fans out
  over that member's existing live 1:1 conversation (`SendGroup` in
  `pkg/conv/conversation.go` and `pkg/conv/group.go`). Hybrid live
  sessions therefore cover pairwise groups with no separate group
  handshake.
- Go standard library `crypto/mlkem` only, ML-KEM-1024, matching S10.

Out of scope for v0.7.0:

- MLS shared channels. `pkg/mls` uses RFC 9420 suite 1
  `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`
  (`pkg/mls/identity.go`). That suite stays classical. Post-quantum
  MLS is a separate tracking item. This RFC does not claim PQ
  protection on MLS suite 1.
- Identity and prekey signatures stay Ed25519.
- The Double Ratchet stays classical X25519. Live `Session` is a
  separate codec from the async X3DH / PQXDH + Double Ratchet path
  (`pkg/session/session.go` package comment). wire-v3 stays a
  lightweight live handshake. It does not adopt Double Ratchet state.

S15 left two questions open. This RFC locks them as follows: default
live policy is wire-v2 fallback with a visible classical badge, and
strict PQ-only is opt-in; live wire-v3 stays a lightweight `Session`
handshake.

## Current wire-v2 handshake

`WireVersion` is `2`. Handshake, resume, and chat frames carry that
byte at offset 1. `checkWire` rejects any other version with
`ErrVersion`.

Admission proof, unchanged by this RFC:

- `DeriveHandshakeKey` computes X25519 of the two identity keys and
  runs HKDF-SHA256 with salt = request id and info
  `surface-admit-v2`.
- That 32-byte `HandshakeKey` keys HMAC-SHA256 (`proofMAC`). Live
  handshake authenticators are these HMACs. They are not Ed25519
  signatures.

Offer (`Offer`, type `0x01`):

```
typ(1) || ver(1) || u16(requestID) || u16(callerKey) || dialerEph(32) || mac(32)
```

Reply (`AcceptOffer`, type `0x02`):

```
typ(1) || ver(1) || listenerEph(32) || mac(32)
```

`splitOffer` and `splitReply` require exact lengths. Extra bytes fail.

MAC input (`macInput`) is length-prefixed (`appendLen`, 4-byte
big-endian length) over: type, version, request id, caller key,
target key, caller identity, target identity, dialer ephemeral,
listener ephemeral. The offer MAC uses an empty listener ephemeral.

Session keys (`newSession` / `derive`):

- IKM = ephemeral X25519 shared secret
- salt = `HandshakeKey`
- info = length-prefixed label, caller key, target key
- labels `surface-chain-dialer-v2`, `surface-chain-listener-v2`,
  `surface-resume-v2`
- HKDF-SHA256, 32-byte output

Chat (`Seal` / `Open`): 22-byte header, AES-GCM, per-direction
symmetric chain (`chainStep`). There is no live DH rekey after the
handshake.

Resume (`ResumeOffer` / `AcceptResume`, types `0x05` / `0x06`):
authenticated with the resume key. Resume continues the same chain
keys. It does not run a new ECDH. `Session` chain keys stay in
process. Default resume window is 60s (`--resume-window`).

Call path: `pkg/conv.Gate.DialAdmitted` / `AcceptAdmitted` / `Take`,
and `pkg/conv` ICE, UDP punch, and relay attempts, all call
`session.Offer`, `AcceptOffer`, and `FinishOffer`. On accept failure
`finishAdmit` closes the carrier. `Gate.Take` and `splitResumeLocal`
require `session.WireVersion`.

Connectors never see these frames. Chat stays on the direct
WebSocket or ICE path.

## wire-v3 framing

Version byte `3`. Type bytes stay `0x01`..`0x06`. Chat and resume
layouts stay the same except the version byte and the v3 keys.

One ML-KEM-1024 exchange, matching the current two-message live
handshake:

- Dialer generates an ephemeral X25519 key and an ephemeral
  ML-KEM-1024 key (`crypto/mlkem.GenerateKey1024`).
- Listener generates an ephemeral X25519 key and encapsulates to the
  dialer's ML-KEM encapsulation key (`Encapsulate`).

Sizes from `crypto/mlkem`: encapsulation key 1568 bytes, ciphertext
1568 bytes, shared key 32 bytes. X25519 public keys stay 32 bytes.

Offer v3:

```
typ(1) || 3 || u16(requestID) || u16(callerKey) || dialerEph(32) || kemEK(1568) || mac(32)
```

Reply v3:

```
typ(1) || 3 || listenerEph(32) || kemCT(1568) || mac(32)
```

Parsers require those exact lengths. `kemEK` must parse with
`mlkem.NewEncapsulationKey1024`. A v3 frame with a missing or
truncated KEM field is refused.

A bidirectional KEM (two ciphertexts) would need a third flight or a
single frame larger than `MaxCarrierMessage` (2048). This RFC keeps
one ciphertext.

### Version negotiation

1. A v0.7.0 dialer offers wire-v3 first, unless strict mode is off
   and this peer identity is already known to be wire-v2 only.
2. A v0.7.0 listener that reads version 3 completes wire-v3. It does
   not answer a v3 offer with a v2 reply.
3. A v0.6.x listener runs `checkWire`, sees version 3, returns
   `ErrVersion`, and `finishAdmit` closes the carrier.
4. After that refusal, a v0.7.0 dialer may retry the same request on
   a new carrier with wire-v2, unless strict PQ-only is set.
5. A v0.7.0 listener that reads a valid wire-v2 offer completes
   wire-v2, unless strict PQ-only is set.
6. A dialer that offered v3 accepts only a v3 reply. A v2 reply on
   that attempt is refused.

`HandshakeKey` stays on `surface-admit-v2` so a v0.7.0 client and a
v0.6.x client still share the admission MAC key during fallback.

## Transcript binding

Live authentication today is HMAC-SHA256 under `HandshakeKey`.
wire-v3 keeps that construction and extends the length-prefixed
transcript.

Offer transcript fields, each length-prefixed:

- type `0x01`
- version `3`
- request id
- caller key, target key
- caller identity, target identity
- dialer X25519 ephemeral
- empty listener X25519 ephemeral
- dialer ML-KEM-1024 encapsulation key
- empty KEM ciphertext

Reply transcript fields:

- type `0x02`
- version `3`
- request id
- caller key, target key
- caller identity, target identity
- dialer X25519 ephemeral
- listener X25519 ephemeral
- dialer ML-KEM-1024 encapsulation key
- ML-KEM-1024 ciphertext

Offer MAC remains `HMAC-SHA256(HandshakeKey, offer transcript)`.

`crypto/mlkem` `Decapsulate` returns an error only when the
ciphertext length is wrong. A 1568-byte ciphertext that is otherwise
invalid does not return an error; it yields a shared key that does
not match the encapsulator (FIPS 203 implicit rejection). PQXDH
detects that later because the first Double Ratchet payload fails to
open (`TestTamperedPQCiphertextLeavesOPKUnused`). Live wire-v2 has
no such payload: the reply MAC is keyed only by `HandshakeKey`.
wire-v3 therefore confirms the hybrid secret on the reply:

```
th = SHA-256(offer transcript || reply transcript without mac)
confirm = HKDF-SHA256(
    ikm  = ss_x25519 || ss_mlkem,
    salt = HandshakeKey,
    info = appendLen("surface-confirm-v3") || appendLen(th),
    L    = 32)
reply mac = HMAC-SHA256(confirm, reply transcript)
```

`FinishOffer` refuses the reply when this MAC fails. A tampered
ciphertext, swapped ephemeral, stripped KEM field, or version rewrite
then fails before chat keys are used.

The same `th` is bound into the session KDF below, so chain keys
depend on version, identities, both X25519 ephemerals, the KEM
encapsulation key, and the KEM ciphertext.

## HKDF inputs and labels

Existing labels that wire-v3 must not reuse:

- live: `surface-admit-v2`, `surface-chain-dialer-v2`,
  `surface-chain-listener-v2`, `surface-resume-v2`
- async: `surface-x3dh-v1`, `surface-x3dh-v1-pq`, `surface-pqxdh-v1`
- other: `surface-spk-v1`, `surface-pqpk-v1`, `surface-mailbox-v2`,
  `surface-mailbox-hpke-v1`, `surface-dr-rk-v1`, `surface-dr-msg-v1`,
  `surface-ice-frame-v1`

wire-v3 labels:

| Label | Use |
| --- | --- |
| `surface-confirm-v3` | Reply key confirmation |
| `surface-hybrid-live-v3` | Extract the live root secret |
| `surface-chain-dialer-v3` | Dialer send chain |
| `surface-chain-listener-v3` | Listener send chain |
| `surface-resume-v3` | Resume MAC key |

Hybrid IKM is the concatenation of the two 32-byte shared secrets.
Both are required. HKDF-SHA256 uses the same `hkdf.Key` Extract+Expand
pattern as current `derive`.

```
ikm  = ss_x25519 || ss_mlkem          // 64 bytes
salt = HandshakeKey
root = HKDF-SHA256(ikm, salt,
         appendLen("surface-hybrid-live-v3") || appendLen(th) ||
         appendLen(callerKey) || appendLen(targetKey),
         32)

send/recv/resume = HKDF-SHA256(
         ikm  = root,
         salt = HandshakeKey,
         info = appendLen(label) || appendLen(callerKey) || appendLen(targetKey),
         32)
```

Dialer send label is `surface-chain-dialer-v3`. Listener send label
is `surface-chain-listener-v3`. Resume uses `surface-resume-v3`.
Changing either `ss_x25519` or `ss_mlkem` changes `root` and every
derived key.

Chat encryption after the handshake stays AES-GCM with `chainStep`.
Only the version byte and the v3 chain keys change.

## Downgrade policy

Approved default: a v0.7.0 client talking to a wire-v2 peer falls
back to wire-v2. The TUI shows a visible classical badge. Proposed
copy, matching current `cryptoHeader` style:

- hybrid live: `wire-v3 · hybrid X25519+ML-KEM-1024 · live`
- classical fallback: `wire-v2 · classical X25519 · live`

The classical badge is the same live classical badge v0.6.0 already
shows. Fallback is visible. It is not a silent PQ claim.

Strict PQ-only is opt-in and refuses wire-v2:

- flag: `--live-pq-only`
- env: `SURFACE_LIVE_PQ_ONLY=1` (also `true` / `t`, matching
  `SURFACE_ALLOW_CLASSIC_FALLBACK`)

Strict mode does not change async `SURFACE_ALLOW_CLASSIC_FALLBACK`.
The two settings stay independent.

### Why a completed new-to-new handshake cannot be downgraded

Assume both peers are v0.7.0 and strict mode is irrelevant because
both speak v3.

1. The dialer offers version 3. Version, both identity strings, both
   X25519 ephemerals, and the ML-KEM encapsulation key are in the
   offer transcript and offer MAC.
2. An on-path attacker cannot rewrite the offer to version 2: the
   MAC fails, and a v0.7.0 listener that accepted version 3 will not
   emit a v2 reply.
3. The attacker cannot strip `kemEK` or `kemCT`: parsers require
   exact lengths, and those fields are in the transcript, `th`,
   confirm key, and root KDF.
4. The attacker cannot replace the reply with a classical X25519
   reply: the dialer offered v3 and `FinishOffer` requires a v3
   reply whose confirm MAC covers the KEM ciphertext.
5. Completing v3 without the ML-KEM secret produces a confirm MAC
   the dialer rejects.

So a handshake that both sides complete as wire-v3 cannot be turned
into a classical session while both peers still believe they
finished v3.

### Compatibility fallback and first contact

Unmodified wire-v2 frames have no spare authenticated field. Offer
and reply parsers require exact lengths, so a TLS-style downgrade
sentinel cannot be added to v2 without changing old clients.

A v0.6.x listener that receives a v3 offer closes the carrier. An
on-path attacker can also close or drop that attempt. After a failed
v3 attempt, default policy retries wire-v2 so a real old peer can
still chat. That retry is first-contact indistinguishable from a
forced fallback. The classical badge is the user-visible signal.

After a peer identity has completed wire-v3 once, the client records
that capability and refuses later wire-v2 from that identity. Persist
the pin next to the existing peer pin. Exact file layout is an
implementation choice for M2/M3.

Strict PQ-only refuses the v2 retry, so first-contact new-to-new
cannot be forced onto wire-v2. New-to-old then fails, which is the
point of the setting.

## Resume and rekey

- A wire-v3 session resumes with version 3 resume frames and
  `surface-resume-v3`. A version mismatch is refused.
- Resume continues the existing chain keys. It does not run a new
  X25519 or ML-KEM exchange.
- Live `Session` has no in-session DH rekey today. wire-v3 keeps
  that. A new hybrid handshake happens only on a new admitted
  request.
- `Session` keys stay in process. Resume covers a carrier drop
  inside the resume window, not a process restart.
- A resumed hybrid session keeps the hybrid badge. A resumed
  fallback session keeps the classical badge.
- Pairwise group fan-out uses the live conversation after resume,
  so group lines inherit the same session keys.

## Interop matrix

| Dialer | Listener | Default policy | Strict PQ-only |
| --- | --- | --- | --- |
| old wire-v2 | old wire-v2 | wire-v2 classical | n/a (old clients have no strict flag) |
| old wire-v2 | new v0.7.0 | wire-v2 classical, visible classical badge | refuse |
| new v0.7.0 | old wire-v2 | v3 refused, retry wire-v2, visible classical badge | refuse after v3 fails |
| new v0.7.0 | new v0.7.0 | wire-v3 hybrid | wire-v3 hybrid |
| strict v0.7.0 | old wire-v2 | refuse | refuse |
| old wire-v2 | strict v0.7.0 | refuse | refuse |
| strict v0.7.0 | default v0.7.0 | wire-v3 hybrid | wire-v3 hybrid |

"Old" means v0.5.x or v0.6.x live clients. Those clients only speak
wire-v2. Connectors do not parse session frames, so a v0.6.0
connector can introduce a v0.7.0 live handshake. Run matching client
versions when testing fallback.

## Handshake size and carrier limits

S10 measured async bundles, not live frames
(`docs/reviews/s10-pq-measurements.md`): a bundle with one one-time
prekey grows from 200 B to 1,836 B. Live wire-v3 adds one 1568-byte
KEM field to each handshake flight, about 1.6 KB per frame.

Current typical sizes, request id 36 bytes (connector
`uuid.NewString`) and 43-character peer keys:

| Frame | wire-v2 | wire-v3 |
| --- | ---: | ---: |
| Offer | 149 B | 1,717 B |
| Reply | 66 B | 1,634 B |

Worst-case offer uses `MaxIDChars` 64 and `MaxKeyChars` 128
(`internal/connector/limits.go`): v2 offer 262 B, v3 offer 1,830 B.

Limits to check in M2 measurements:

| Path | Limit | Hybrid handshake fit |
| --- | --- | --- |
| Direct WebSocket (`coder/websocket` v1.8.15) | default read limit 32,768 B; `WrapWebSocket` does not raise it | fits |
| ICE / UDP / relay adapter | `MaxCarrierMessage` = 2048 (`internal/transportadapters/udp.go`) | 1,830 B offer fits; 218 B margin |
| ICE seal | 4-byte length + 12-byte nonce + 16-byte tag around the session frame | sealed v3 offer ≈ 1,749 B typical |
| pion/ice v4.4.10 | `receiveMTU` 8192 | fits |
| pion/turn v5.1.5 | ChannelData / datagram path; Surface still caps at 2048 before TURN | fits if the 2048 cap holds |
| Connector HTTP body | default `MaxBodyBytes` 8192 | handshake frames do not traverse the connector |
| Connector ICE signaling | 64 candidates, 512-byte candidate strings | candidates only, not handshake frames |
| Mailbox | 16 KiB lines | async path, not live handshake |

IPv6 minimum MTU is 1280 bytes, so a 1,717-byte offer may fragment.
M2 should record whether ICE/TURN still delivers those datagrams.

Do not put both the 1568-byte encapsulation key and the 1568-byte
ciphertext on one frame without raising `MaxCarrierMessage`.

## Failure modes

| Condition | Result |
| --- | --- |
| Version byte not 2 or 3 | `ErrVersion` |
| v3 offer with wrong length or bad `kemEK` | refuse |
| v3 reply with wrong length or bad `kemCT` length | refuse |
| Offer or reply MAC mismatch | refuse |
| Confirm MAC mismatch after implicit-rejection KEM | refuse |
| Dialer offered v3, received v2 reply | refuse |
| Listener received v3, strict or otherwise | never reply v2 |
| v3 attempt fails against old peer, default policy | retry wire-v2, classical badge |
| v3 attempt fails, strict PQ-only | refuse, no v2 retry |
| Known-v3 peer later offers v2 | refuse |
| Resume version differs from the live session | refuse |
| Frame larger than `MaxCarrierMessage` on ICE/UDP/relay | carrier refuse |
| WebSocket message larger than 32,768 B | connection close (`StatusMessageTooBig`) |

Failed handshakes close the carrier, matching current `finishAdmit`.

## Test plan

M2/M3 implement these checks. This RFC PR adds none of them.

- `go test -race -count=1 ./...`
- KATs: fixed identity seeds, fixed X25519 ephemerals, fixed
  ML-KEM seed (`mlkem.NewDecapsulationKey1024`), expected `th`,
  confirm key, root, chain keys, and resume key. Changing either
  shared secret must change the session keys. Labels must not
  collide with `surface-pqxdh-v1` or the `-v2` live labels.
- Downgrade and tamper: rewrite version 3 to 2; strip KEM fields;
  flip a ciphertext byte; swap identity strings; send a v2 reply to
  a v3 offer; retry v2 after a completed v3 with the same peer;
  strict mode against a v2 peer.
- Interop: new↔new hybrid; new↔old fallback with classical badge;
  strict↔old refuse; pairwise `SendGroup` over a hybrid live
  session.
- Fuzz the v3 offer and reply parsers (`go test -fuzz`) with
  truncated frames, long frames, wrong version, and random KEM
  bytes.
- Benchmarks: `go test -bench=... -benchmem ./pkg/session` for
  wire-v2 vs wire-v3 live handshake size and latency, recorded in a
  `docs/reviews/` note using the S10 methodology.
- TUI golden tests for the hybrid badge and the classical fallback
  badge (M3).

## Implementation notes for later PRs

- Keep `crypto/mlkem` as the only PQ dependency.
- Teach `OfferNames`, `checkWire`, `Gate.Take`, and
  `splitResumeLocal` to accept version 3 without breaking version 2.
- Zero KEM private keys and shared secrets after use, matching
  current `clear` of ECDH output.
- Do not update `SECURITY.md` or `README.md` Limits until the
  handshake ships. Those pages still correctly describe v0.6.0.

## Spec notes against current code

S15 evidence was checked at v0.5.1 `fe823872`. This RFC follows
`main` at `c9d5f1e`. The cited live-code locations still match:
`pkg/conv/group.go` `Group` and `SendGroup`, `pkg/conv/conversation.go`
`SendGroup`, `pkg/mls/identity.go` suite name, `mls-go` v1.10.0.

Follow the code where S15 is looser:

- Live handshake authenticators are HMAC-SHA256 under
  `HandshakeKey`, not Ed25519 signatures.
- S15 asks to bind the ML-KEM encapsulation key and ciphertext.
  One KEM ciphertext is enough for the two-message live handshake.
- S15 asked for explicit fallback. The approved default is
  transparent wire-v2 fallback with a visible classical badge.
