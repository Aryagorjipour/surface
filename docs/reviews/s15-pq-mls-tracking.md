# S15 post-quantum MLS tracking

Short tracking note for post-quantum MLS on Surface shared channels.
This is not an implementation plan and not a review of landed code.

Checked: 2027-01-02.

## Current state

Surface MLS channels use `pkg/mls` on RFC 9420 suite 1,
`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`. That suite is
classical. Live 1:1 `wire-v3` and offline PQXDH do not change MLS.

The library is `github.com/thomas-vilte/mls-go` `v1.10.0`. The
`v1.10.0` package docs list supported suites `0x0001`, `0x0002`,
`0x0003`, and `0x0005`. Those are the RFC 9420 classical suites.
No ML-KEM or hybrid MLS suite is listed for that version.
Source: https://pkg.go.dev/github.com/thomas-vilte/mls-go@v1.10.0

RFC 9420 itself registers classical cipher suites only.

## Upstream

IETF: `draft-ietf-mls-pq-ciphersuites-09`, "ML-KEM and Hybrid Cipher
Suites for Messaging Layer Security (MLS)", published 2026-12-23.
It is an active Internet-Draft, not an RFC. Datatracker status on
2027-01-02:

- WG state: Submitted to IESG for Publication
- IESG state: IESG Evaluation - Defer
- On the agenda of the 2027-01-07 IESG telechat
- Has a DISCUSS
- IANA review state: IANA OK - Actions Needed

The draft proposes suites `0x0010` through `0x0017` and `0x0020`
through `0x0022`. Several of those keep classical signatures
(Ed25519 or ECDSA) and add ML-KEM or hybrid KEMs. Suites `0x0020`
through `0x0022` add ML-DSA signatures. The draft states that the
classical-signature suites address harvest-now-decrypt-later
confidentiality and do not provide full post-quantum authentication.

Source: https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/

`mls-go` issue 134 is open. It discusses a KEM and signature
abstraction before PQ suites. The maintainer asked contributors to
hold code until an audit-fix series landed, and to keep any PQ suite
experimental until the draft and code points are final. Later
comments on that issue, through 2026-12-17, cover signature-key
refactors. They do not record a merged PQ suite.
Source: https://github.com/thomas-vilte/mls-go/issues/134

Unverified here:

- Whether `mls-go` `main` after `v1.10.0` has unpublished PQ work
- Whether OpenMLS or other stacks have shipped the draft suites in a
  form Surface could interop against
- The outcome of the 2027-01-07 IESG telechat

## Criteria to adopt

Adopt a post-quantum MLS suite only when all of these hold:

1. The IETF document is an RFC, and IANA has registered the chosen
   cipher-suite code points.
2. `mls-go`, or a replacement library already acceptable to Surface,
   implements that suite, including KeyPackage, Welcome, Commit, and
   application messages, and publishes interop or working-group
   vectors for it.
3. Surface can keep using the Go standard library for the PQ KEM.
   A new MLS dependency needs its own review.
4. The desk badge, `SECURITY.md`, and README Limits can name the
   suite and say whether signatures stay classical.
5. An internal review covers the new suite. An external audit is
   still required before claiming audited MLS.

Until those criteria hold, MLS suite 1 stays classical.
