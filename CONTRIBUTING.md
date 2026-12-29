# Contributing to Proxelo

**Direct pushes to `main` are forbidden.** Every change, including documentation
and releases, must go through a pull request.

**Enable auto-merge on every PR** once it is ready for review. All required
CI/CD checks must pass on the latest PR commit before merging. Never bypass
a failed, missing, skipped, or pending required check.

**All releases must go through [Release Please](.github/workflows/release-please.yml).**
Tag the merged release PR commit only after the matching `proxelo-proxy` tag
is available.

## Start a change

Create a `feat/<name>`, `fix/<name>`, or `chore/<name>` branch from the
latest `main` in your fork or this repository. Make related commits on that
branch, then open one PR for the whole task. Do not open a separate PR for
each small change.

For a bug, include a minimal configuration and
the expected and actual behavior. Remove credentials and private data from
examples, screenshots, and logs.

Use a [Conventional Commit](https://www.conventionalcommits.org/) title such as
`fix: preserve route order when importing nginx locations`. Use `feat:` for
features and `docs:` for documentation.

## Check your work

Run commands from the repository root. Use the Go version in [go.mod](go.mod).
For Go changes, format the files you touched and run:

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

`gofmt -l .` should print no paths. Run the checks relevant to your change:

- **Resource model:** Run `go generate ./internal/model` and commit the
  resulting `internal/model/schema.json` changes. Update the
  [reference](docs/reference.md) and affected [examples](examples/).
- **Compiler:** Test the snapshot contract with `TestRoundTrip` as described
  in [Development](README.md#development). Run `go test ./internal/compile -update`
  only for intentional changes to golden snapshots. Review the diff before
  committing it.
- **Web console:** Run `bun install --frozen-lockfile` and `bun run build`
  in `web/` before building the Go binary. Use that binary for the
  [end-to-end tests](README.md#development).
- **Helm:** Run `helm lint charts/proxelo` and render the affected settings
  with `helm template`. Include the values used in the PR.

## Submit the PR

Push your branch and open a PR targeting `main`. Include the test results and
explain anything you could not run locally. If the change affects snapshots,
link the corresponding [API](https://github.com/null-variable/proxelo-api) and
[proxy](https://github.com/null-variable/proxelo-proxy) changes and describe
how older proxies handle the new configuration.

The [CI workflow](.github/workflows/ci.yml) combines Go, Helm, web, proxy
integration, and nginx conformance results in `validate`. After any new push,
wait for fresh results and address review feedback before merging.
