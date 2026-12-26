# Contributing

Start from the current `main` line. Do the work on a short-lived branch
taken from that line. Offer the work back as a pull request.

Do not push directly to `main`. Do not force-push `main`.

The pull request says what a person can observe. Link a public issue when
one exists.

Published checks must pass before acceptance. Those checks are vet, test,
the program builds (`cmd/connector`, `cmd/surface`, and `cmd/relay`), the
reproducible release build, govulncheck, and lint.

`pkg/session`, `pkg/conv`, `pkg/mls`, and `pkg/connectorclient` are
public `v0.x` Go core packages. Those `v0.x` APIs may still evolve
before `v1.0`.

## Contributor License Agreement

Surface on `main` is licensed under GNU AGPL-3.0. Outside contributors
must sign [CLA.md](CLA.md) on their first pull request. The check is
enforced by [.github/workflows/cla.yml](.github/workflows/cla.yml). Sign
by commenting `I have read the CLA Document and I hereby sign the CLA`
on the pull request. The CLA lets the project offer Surface under both
AGPL-3.0 and commercial licenses.

## Local checks

Run these from the repository root. CI uses Go 1.27.5 from `go.mod`.

```sh
go vet ./...
go test -race -count=1 -timeout 5m ./...
go build -o bin/connector ./cmd/connector
go build -o bin/surface ./cmd/surface
go build -o bin/relay ./cmd/relay
bash scripts/release_test.sh
bash scripts/govulncheck.sh
golangci-lint run --timeout 5m
```

Use golangci-lint v2.14.0 for the last command. CI pins that version.

`just` 1.58.0 or newer and Docker are for the run book. See [deployments/README.md](deployments/README.md). The commands in this section do not need them.

A change that adds behavior includes a check that fails before the change
and passes after it.

With one maintainer, that person may accept their own pull request after
the checks pass. When a second maintainer exists, that person must approve.

Delete the short-lived branch after acceptance. `main` stays releasable.

Conduct reports are described in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
Flaw reports are described in [SECURITY.md](SECURITY.md).

Do not add assistant-instruction files to this repository.
