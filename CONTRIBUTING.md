# Contributing to Bronze

Welcome to **Bronze** (`github.com/living-metal/bronze`). This document defines the branching, commit, testing and release conventions used across the repository.

## Branch protection (`main`)

Changes land on `main` through pull requests:

- **Pull requests required:** Avoid direct pushes to `main`.
- **Linear history:** Prefer **Squash and merge** using the Conventional Commit PR title as the commit subject.
- **Required checks:** Every PR must pass `PR Conventions`, `golangci-lint`, `go test -race`, `govulncheck`, `Postgres RLS & Role Isolation`, `Workflow & Script Lint`, `gitleaks` and `Docker Build Check`.
- **Branch cleanup:** Delete merged head branches automatically.

## Branch naming

Name every branch using lowercase kebab-case:

```text
<type>/<issue-number>-<short-kebab-summary>
```

For small maintenance or documentation changes without a dedicated issue, omit `<issue-number>-`:

```text
<type>/<short-kebab-summary>
```

Allowed prefixes (enforced by `PR Conventions` CI):

| Prefix | Purpose | Example |
| --- | --- | --- |
| `feat/` | New capability or endpoint | `feat/12-delivery-retry-worker` |
| `fix/` | Bug fix | `fix/19-duplicate-raw-event-race` |
| `docs/` | Documentation changes | `docs/delivery-trace-guide` |
| `chore/` | Tooling, dependencies or hygiene | `chore/scaffold-ci-cd` |
| `refactor/` | Internal restructuring | `refactor/extract-hmac-verifier` |
| `test/` | Tests or synthetic fixtures | `test/payout-17-delivery-trace` |
| `ci/` | GitHub Actions and automation | `ci/add-sqlc-drift-check` |
| `perf/` | Throughput or latency work | `perf/tune-river-batch-size` |
| `security/` | Cryptography, RLS or SSRF hardening | `security/block-nat64-egress` |
| `release/` | Release preparation | `release/v0.1.0` |

Automated branches from `dependabot/*` and `renovate/*` are exempted automatically.

## PR titles and commit messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>(<optional-lowercase-scope>): <imperative summary>
```

Allowed types: `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`, `perf`, `security`, `build`, `revert`. Append `!` before `:` for breaking changes (for example, `feat(api)!: ...`).

Examples:

- `ci: add SHA-pinned GitHub Actions pipeline and role verification`
- `feat(ingest): commit dedup key, raw event and River job atomically`
- `security(delivery): enforce CIDR denylist inside net.Dialer.Control`
- `fix(projection): reject state regression after settlement`

## Local verification

Install [mise](https://mise.jdx.dev/) (version `2026.11.15` or newer), then install the locked toolchain (`mise.toml` + `mise.lock`) and run local CI checks:

```sh
mise trust
make tools
mise exec -- make ci
```

If you have `mise activate` configured in your shell (or have Go and the pinned tools installed directly), run `make ci` without `mise exec --`. Note that `make tools` (`mise install --locked`) also checks inherited global or parent `mise` configurations; if you keep separate global tools, lock that scope or run `mise install` directly.

After bumping a tool version in `go.mod` or `mise.toml`, regenerate the lockfile with `make tools-lock`, reconcile any matching version or SHA-256 checksum in `.github/workflows/ci.yml` and commit `mise.lock`.

To verify PostgreSQL role separation and database tests locally (requires Docker and `psql`):

```sh
make dev-up
PGPASSWORD=postgres_dev_password make verify-pg-roles
mise exec -- make test-rls
```

See [docs/ci-cd.md](docs/ci-cd.md) for details on every workflow job and how to rehearse releases.

## Pull request checklist

Before requesting review:

1. Branch name and PR title pass `PR Conventions`.
2. PR links the relevant issue (`Closes #N` or `Refs #N`) when applicable.
3. Local checks (`make ci`) pass cleanly.
4. Financial and security invariants hold:
   - Whole-cent `int64` / `BIGINT` amounts with ISO-4217 currency only (no floats).
   - Tenant-scoped tables enforce `FORCE ROW LEVEL SECURITY` and are tested as `bronze_app`.
   - Signature checks use `crypto/subtle.ConstantTimeCompare`.
   - Outbound delivery clients enforce `net.Dialer.Control` SSRF checks and disable redirects.
   - No secrets, real account IDs or unscrubbed PII appear in fixtures or logs.

## Versioning and releases

Bronze follows [Semantic Versioning 2.0.0](https://semver.org/). Pushing a `vX.Y.Z` tag triggers `.github/workflows/release.yml` to run tests, publish cross-platform binaries and SHA-256 checksums with GoReleaser, build and push a multi-arch OCI image to `ghcr.io/living-metal/bronze`, and attach SLSA build provenance attestations.
