# Bronze · CI/CD and release architecture

Last updated: 28 December 2026

Bronze uses GitHub Actions for continuous verification, static security analysis, dependency hygiene and attested releases. Every workflow follows least-privilege permissions (`permissions: {}` at workflow scope, narrow job-level grants) and pins third-party actions to full 40-character commit SHAs.

## Workflows

| Workflow | File | Triggers | Purpose |
| --- | --- | --- | --- |
| **CI** | `.github/workflows/ci.yml` | Push to `main`, PR to `main`, manual | Lint, format, race tests, coverage, `go.mod` tidiness, `govulncheck`, PostgreSQL 16 role/RLS checks, `actionlint` + `shellcheck`, `gitleaks`, multi-arch Docker build check |
| **PR Conventions** | `.github/workflows/pr-conventions.yml` | PR opened/edited/synced/reopened | Enforces Conventional Commit PR titles and lowercase `<type>/<slug>` branch names |
| **CodeQL** | `.github/workflows/codeql.yml` | Push to `main`, PR to `main`, weekly Monday 06:00 UTC, manual | Static security analysis for Go (expand to `javascript-typescript` when `web/` lands) |
| **Release** | `.github/workflows/release.yml` | Semver tags `v*.*.*`, manual dry-run | Tests, GoReleaser cross-platform binaries + SHA-256 checksums, multi-arch `ghcr.io/living-metal/bronze` OCI image and SLSA build provenance attestations |

## Supply-chain controls

1. **SHA-pinned actions:** Every `uses:` step references an immutable commit SHA with its version tag in a trailing comment. `.github/dependabot.yml` opens grouped weekly PRs to keep pinned SHAs current.
2. **Checksum-verified CI binaries:** Tools installed outside Go (`actionlint`, `gitleaks`, and later `sqlc`) verify their release archive against a pinned SHA-256 digest before extraction.
3. **Open-source secret scanning:** `gitleaks` runs from the MIT-licensed release binary so secret scanning works cleanly on GitHub Organization repositories without requiring a commercial license key.
4. **Build provenance attestations:** Tagged releases attach GitHub Artifact Attestations (SLSA provenance) to both release archives (`dist/bronze_*.tar.gz`, `dist/checksums.txt`) and the published `ghcr.io/living-metal/bronze` OCI image digest.
5. **Minimal runtime container:** `Dockerfile` cross-compiles statically (`CGO_ENABLED=0`) on `$BUILDPLATFORM` and ships on `gcr.io/distroless/static-debian12:nonroot` as `nonroot:nonroot`.
6. **Declarative local toolchain (`mise`):** `mise.toml` reads Go directly from `go.mod` (`idiomatic_version_file_enable_tools = ["go"]`), pins `GOTOOLCHAIN=local` and locks `golangci-lint`, `sqlc`, `gitleaks`, `actionlint` and `govulncheck` in a multi-platform `mise.lock` (SHA-256 checksums and provenance across macOS/Linux arm64/x64). `make tools` enforces `mise install --locked`, while CI keeps official `actions/setup-go` and SHA-pinned checks independently.

## Planned CI expansions as milestones land

Keep every active CI check strict (no silent skips). Add the following jobs when their source directories land in `v0.1.0` and `v0.5.0`:

| Milestone | Add to `ci.yml` and `Makefile` | Trigger condition |
| --- | --- | --- |
| `v0.1.0` (Storage) | `sqlc` drift check (`sqlc generate --no-remote` + `diff -ruN internal/db/sqlcgen`) using SHA-256 verified `sqlc` release binary | When `sqlc.yaml` and `db/queries/` are introduced |
| `v0.1.0` (HTTP API) | `openapi` drift check (`go run ./cmd/bronze openapi --out ...` + `diff -u api/openapi.json`) | When Huma routes and `api/openapi.json` are introduced |
| `v0.5.0` (Operator UI) | Web lint, typecheck and build job (`web/`), `embed_ui` Go build check, and `javascript-typescript` in `codeql.yml` | When `web/` is scaffolded |

## Recommended GitHub repository settings

Configure these in **Settings** on `github.com/living-metal/bronze`:

- **Pull requests:** Disable merge commits; enable **Squash merging** (default commit title: *Pull request title*); enable **Automatically delete head branches**.
- **Branch ruleset (`Protect main`):** Note that repository rulesets require GitHub Pro/Team or public visibility. (`codeql.yml` runs full Go analysis and checks SARIF locally while the repository is private, and automatically uploads SARIF to GitHub Code Scanning once public.) Once the repository is made public (or on a qualifying plan):
  - Require pull requests before merging (dismiss stale approvals if reviewers are added).
  - Require linear history and conversation resolution.
  - Block force pushes and branch deletions.
  - Require status checks to pass before merging: `PR Conventions`, `golangci-lint`, `go test -race`, `govulncheck`, `Postgres RLS & Role Isolation`, `Workflow & Script Lint`, `gitleaks`, `Docker Build Check`.
- **Code security:** Enable Dependabot alerts, Dependabot security updates and Secret scanning with Push protection.
