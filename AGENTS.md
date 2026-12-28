# AGENTS.md — Bronze engineering and agent guide

This file sets repository-level rules for engineers and coding agents working in `github.com/living-metal/bronze` (part of [Living Metal](https://livingmetal.dev)).

Read these before making structural changes:
- Scope, demo and milestones: [BRIEF.md](BRIEF.md)
- Developer surfaces and CLI conventions: [docs/implementation.md](docs/implementation.md)
- CI/CD pipeline and required checks: [docs/ci-cd.md](docs/ci-cd.md)
- Branching, commits and PR conventions: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security invariants: [SECURITY.md](SECURITY.md)

## Architecture boundaries

- **Single binary:** Go 1.27+, `cobra`, `chi`, `Huma` (OpenAPI 3.1), `pgx/v5`, `sqlc`, `goose`, `log/slog`.
- **Transactional queue:** River on PostgreSQL 16+ inside the dedicated `river` schema.
- **Storage:** Provider-agnostic PostgreSQL 16+ with strict role separation (`bronze_migrator` owns tables and runs migrations; `bronze_app` has `NOSUPERUSER` and `NOBYPASSRLS`).
- **Node-free default builds:** Default `go build ./...` and `go test -race ./...` must never require Node.js. When the embedded dashboard (`web/`) is added later, gate `//go:embed` behind `//go:build embed_ui` with a `!embed_ui` fallback.
- **Forbidden dependencies:** Do not add ORMs (`gorm.io/gorm`, `entgo.io/ent`, `github.com/jmoiron/sqlx`), vendor-specific Postgres auth SDKs or mandatory external message brokers. Enforced by `depguard` in `.golangci.yml`.

## Non-negotiable financial and security invariants

1. **Keep facts separate:** A webhook receipt, a normalized canonical event, a delivery attempt and an external ledger row are distinct facts with separate IDs and timestamps. Link them through explicit, scoped references — never by a shared ID or matching amount.
2. **An acknowledgement is not a booking:** HTTP 204 from a receiver proves delivery acknowledgement, not that a business posting occurred. Never claim downstream exactly-once execution.
3. **Whole-cent money only:** Store and compute amounts as non-negative `int64` / PostgreSQL `BIGINT` minor units paired with 3-character ISO-4217 currency codes. Never use `float32`, `float64`, `REAL` or `DOUBLE PRECISION` for money. Never compare across currencies. Use `dec.UseNumber()` when decoding dynamic JSON.
4. **Explicit scope and RLS:** Every tenant-scoped table carries `tenant_id`, `environment` and `FORCE ROW LEVEL SECURITY`. Test isolation as `bronze_app` (never `postgres` or `bronze_migrator`), verifying fail-closed behavior on unset context, cross-tenant isolation and cross-environment isolation.
5. **Durable transaction boundaries:** Commit deduplication key, raw event and River job in one `pgx.Tx`. Commit canonical event, local projection updates and planned delivery jobs in one `pgx.Tx`. Keep network I/O outside database transactions.
6. **Cryptography and SSRF defense:** Use `crypto/subtle.ConstantTimeCompare` for signature verification and enforce replay windows. Outbound HTTP clients must validate resolved IPs inside `net.Dialer.Control`, disable redirects, disable implicit proxy env vars (`Proxy: nil`) and cap response body reads with `io.LimitReader`.
7. **Secret and payload hygiene:** Keep secrets, raw payloads and PII out of logs, startup banners and test fixtures. Use 100% synthetic test fixtures.

## Go and database hygiene

- Propagate caller `ctx` everywhere; avoid `context.Background()` in request handlers and workers.
- Do not spawn unmanaged goroutines in handlers or workers; use River for durable async work.
- Set explicit timeouts on HTTP servers (`ReadHeaderTimeout`, etc.) and clients.
- Always `defer tx.Rollback(ctx)`, `defer rows.Close()` and check `rows.Err()`.
- Never edit generated files (`internal/db/sqlcgen/*`, `api/openapi.json`) by hand once codegen is introduced; update sources and regenerate.
- Never mutate merged migrations; add new sequential `goose` migrations.

## Verification before opening or updating a PR

Run `make ci` (which executes `fmt-check`, `lint`, `test-race` and `build`). When touching database roles, migrations or RLS code, also run `make dev-up && make verify-pg-roles && make test-rls`.
