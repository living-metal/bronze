![Bronze — Financial webhook hub](https://assets.livingmetal.dev/brand/bronze/github/readme-banner.png)

# Bronze

**Trace every webhook.** Verify and record incoming financial webhooks. Follow each delivery attempt in a self-hosted hub.

The provider sent the sale twice. Billing returned HTTP 503 on the first attempt. Bronze separates the receipt history from each delivery attempt.

> Status: repository scaffolded for v0.1.0 (new implementation; earlier prototype archived at [living-metal/bronze-archive](https://github.com/living-metal/bronze-archive)). See [BRIEF.md](BRIEF.md) for scope and milestones, [docs/implementation.md](docs/implementation.md) for proposed developer surfaces and [docs/ci-cd.md](docs/ci-cd.md) for CI/CD and release practices.

## Quick start

Requirements: Go 1.27+, Docker (for local PostgreSQL 16) and `golangci-lint` v2.16.0.

```sh
# Run local CI checks (format check, lint, race tests and build)
make ci

# Build and verify the CLI binary
make build
./bin/bronze version

# Start local PostgreSQL 16 with bronze_migrator / bronze_app roles
make dev-up
make verify-pg-roles
make test-rls
```

Run `make help` to list all available development targets.

## Documentation

- [Project brief](BRIEF.md) — goals, architecture, reliability test design and milestones
- [Developer surfaces](docs/implementation.md) — CLI output, headers and event inspector tokens
- [CI/CD and release architecture](docs/ci-cd.md) — workflows, supply-chain pinning and repository settings
- [Contributing](CONTRIBUTING.md) — branching, Conventional Commits and PR checklist
- [Security policy](SECURITY.md) — vulnerability reporting and core security invariants

A [Living Metal](https://livingmetal.dev) project.
