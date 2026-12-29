![Bronze — Financial webhook hub](https://assets.livingmetal.dev/brand/bronze/github/readme-banner.png)

# Bronze

**Trace every webhook.** Verify and record incoming financial webhooks. Follow each delivery attempt in a self-hosted hub.

The provider sent the sale twice. Billing returned HTTP 503 on the first attempt. Bronze separates the receipt history from each delivery attempt.

> Status: v0.1.0 transactional webhook ingestion, PostgreSQL 16+ tenant RLS schema and River queue foundation (earlier prototype archived at [living-metal/bronze-archive](https://github.com/living-metal/bronze-archive)). See [BRIEF.md](BRIEF.md) for scope and milestones, [docs/implementation.md](docs/implementation.md) for proposed developer surfaces and [docs/ci-cd.md](docs/ci-cd.md) for CI/CD and release practices.

## Quick start

Bronze uses [mise](https://mise.jdx.dev/) (`mise.toml` + `mise.lock`) to pin Go (read directly from `go.mod`), `golangci-lint`, `sqlc`, `gitleaks`, `actionlint`, `shellcheck` and `govulncheck`. Contributors with Go and `golangci-lint` already installed can also run `make ci` directly without `mise`.

```sh
# Trust the repo config and install the locked toolchain
mise trust
make tools

# Run local CI checks (format check, lint, sqlc, OpenAPI, race tests and build)
mise exec -- make ci
./bin/bronze version

# Start local PostgreSQL 16 (provisions `bronze` dev DB and disposable `bronze_test` DB)
# Requires Docker and the PostgreSQL client (psql)
make dev-up
PGPASSWORD=postgres_dev_password make verify-pg-roles
mise exec -- make test-rls
```

## Run locally

Apply migrations as `bronze_migrator`, generate a local 32-byte encryption key and start the API server and worker as least-privilege `bronze_app`:

```sh
# 1. Apply application and River migrations
export BRONZE_MIGRATOR_DATABASE_URL="postgres://bronze_migrator:bronze_migrator_dev@127.0.0.1:5432/bronze?sslmode=disable"
./bin/bronze migrate up

# 2. Start the ingestion HTTP server (generate a local 32-byte key first)
export BRONZE_DATABASE_URL="postgres://bronze_app:bronze_app_dev@127.0.0.1:5432/bronze?sslmode=disable"
export BRONZE_ENCRYPTION_KEY="$(openssl rand -hex 32)"
export BRONZE_ENCRYPTION_KEY_VERSION=1
./bin/bronze serve --addr :8080

# 3. Start a background River worker in another terminal
export BRONZE_DATABASE_URL="postgres://bronze_app:bronze_app_dev@127.0.0.1:5432/bronze?sslmode=disable"
./bin/bronze worker
```

When rotating `BRONZE_ENCRYPTION_KEY`, bump `BRONZE_ENCRYPTION_KEY_VERSION` and keep earlier versions in `BRONZE_PREVIOUS_ENCRYPTION_KEYS="1:<previous-key>"` until all sources are re-encrypted.

### Container usage

The container image defaults to `serve`. Override the command for migrations or workers:

```sh
docker run --rm -p 8080:8080 \
  -e BRONZE_DATABASE_URL="postgres://bronze_app:bronze_app_dev@host.docker.internal:5432/bronze?sslmode=disable" \
  -e BRONZE_ENCRYPTION_KEY="$(openssl rand -hex 32)" \
  ghcr.io/living-metal/bronze:latest serve

docker run --rm \
  -e BRONZE_DATABASE_URL="postgres://bronze_app:bronze_app_dev@host.docker.internal:5432/bronze?sslmode=disable" \
  ghcr.io/living-metal/bronze:latest worker
```

If you activate `mise` in your shell (`mise activate`), you can omit `mise exec --` and run `make ci` directly. Run `make help` to list all targets.

## Documentation

- [Project brief](BRIEF.md) — goals, architecture, reliability test design and milestones
- [Developer surfaces](docs/implementation.md) — CLI output, headers and event inspector tokens
- [CI/CD and release architecture](docs/ci-cd.md) — workflows, supply-chain pinning and repository settings
- [Contributing](CONTRIBUTING.md) — branching, Conventional Commits and PR checklist
- [Security policy](SECURITY.md) — vulnerability reporting and core security invariants

A [Living Metal](https://livingmetal.dev) project.
