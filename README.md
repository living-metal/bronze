![Bronze — Financial webhook hub](https://assets.livingmetal.dev/brand/bronze/github/readme-banner.png)

# Bronze

**Trace every webhook.** Verify and record incoming financial webhooks. Follow each delivery attempt in a self-hosted hub.

The provider sent the sale twice. Billing returned HTTP 503 on the first attempt. Bronze separates the receipt history from each delivery attempt.

> Status: repository scaffolded for v0.1.0 (new implementation; earlier prototype archived at [living-metal/bronze-archive](https://github.com/living-metal/bronze-archive)). See [BRIEF.md](BRIEF.md) for scope and milestones, [docs/implementation.md](docs/implementation.md) for proposed developer surfaces and [docs/ci-cd.md](docs/ci-cd.md) for CI/CD and release practices.

## Quick start

Bronze uses [mise](https://mise.jdx.dev/) (`mise.toml` + `mise.lock`) to pin Go (read directly from `go.mod`), `golangci-lint`, `sqlc`, `gitleaks`, `actionlint` and `govulncheck` across all Living Metal repositories. Contributors with an existing Go toolchain can also run `make` directly without installing `mise`.

```sh
# Trust the repo config and install the locked toolchain
mise trust
make tools

# Run local CI checks (format check, lint, race tests and build)
mise exec -- make ci

# Build and verify the CLI binary
mise exec -- make build
./bin/bronze version

# Start local PostgreSQL 16 with bronze_migrator / bronze_app roles (requires Docker)
make dev-up
make verify-pg-roles
mise exec -- make test-rls
```

If you activate `mise` in your shell (`mise activate`), you can omit the `mise exec --` prefix and run `make ci` directly. Run `make help` to list all targets.

## Documentation

- [Project brief](BRIEF.md) — goals, architecture, reliability test design and milestones
- [Developer surfaces](docs/implementation.md) — CLI output, headers and event inspector tokens
- [CI/CD and release architecture](docs/ci-cd.md) — workflows, supply-chain pinning and repository settings
- [Contributing](CONTRIBUTING.md) — branching, Conventional Commits and PR checklist
- [Security policy](SECURITY.md) — vulnerability reporting and core security invariants

A [Living Metal](https://livingmetal.dev) project.
