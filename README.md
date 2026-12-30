![Bronze — Financial webhook hub](https://assets.livingmetal.dev/brand/bronze/github/readme-banner.png)

# Bronze

**Trace every webhook.** Verify and record incoming financial webhooks. Follow each delivery attempt in a self-hosted hub.

The provider sent the sale twice. Billing returned HTTP 503 on the first attempt. Bronze separates the receipt history from each delivery attempt.

> Status: v0.3.0 constrained delivery, retries, dead letters and bounded replay, on top of transactional webhook ingestion, canonical event normalization, PostgreSQL 16+ tenant RLS schema and River queue (earlier prototype archived at [living-metal/bronze-archive](https://github.com/living-metal/bronze-archive)). See [BRIEF.md](BRIEF.md) for scope and milestones, [docs/implementation.md](docs/implementation.md) for proposed developer surfaces and [docs/ci-cd.md](docs/ci-cd.md) for CI/CD and release practices.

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

Create a persistent local `.env` file (gitignored) once so the same AES-256-GCM master key is reused across restarts. Regenerating `BRONZE_ENCRYPTION_KEY` on restart makes previously encrypted source signing secrets unreadable.

```sh
# 1. Initialize .env once with a persistent local 32-byte encryption key
cp .env.example .env
sed -i.bak "s/^BRONZE_ENCRYPTION_KEY=$/BRONZE_ENCRYPTION_KEY=$(openssl rand -hex 32)/" .env && rm -f .env.bak
set -a && source .env && set +a

# 2. Apply application and River migrations as bronze_migrator
./bin/bronze migrate up

# 3. Start the ingestion HTTP server as least-privilege bronze_app
./bin/bronze serve --addr :8080

# 4. Start a background River worker in another terminal
set -a && source .env && set +a
./bin/bronze worker
```

> **v0.3.0 scope notes:**
> - **Migrations connection:** `bronze migrate up` and `bronze migrate down` serialize operations with PostgreSQL session advisory locks, so `BRONZE_MIGRATOR_DATABASE_URL` must connect directly to PostgreSQL or through session-mode pooling (not PgBouncer transaction pooling).
> - **Source provisioning:** There are no administrative tenant, source or API key CLI commands or HTTP endpoints yet. Delivery routes are managed through `/v1/routes`. To test end-to-end ingestion against local Postgres, run `mise exec -- make test-rls` (which provisions synthetic tenants and AES-256-GCM encrypted sources via `internal/crypto` + `internal/db/sqlcgen`).
> - **Worker behavior:** `bronze worker` consumes queued `ingest.normalize_raw_event` jobs and normalizes each receipt into `canonical_events`, `ledger_entries` and `transactions` in one database transaction. The same transaction plans one delivery per matching active or paused route. The worker also needs `BRONZE_ENCRYPTION_KEY` to sign deliveries. Without it, the worker logs a warning, keeps normalizing and leaves planned deliveries queued.
> - **Connection budget:** Each `serve` and `worker` process opens up to `BRONZE_DB_MAX_CONNS` connections (default 50). A worker runs `BRONZE_WORKER_MAX_WORKERS` normalization jobs (default 24, in the default queue) and `BRONZE_WORKER_DELIVERY_MAX_WORKERS` deliveries (default 20, in the dedicated `delivery` queue) at once. Their sum must stay at least 4 below `BRONZE_DB_MAX_CONNS`. A count you leave unset shrinks to fit a smaller pool. PostgreSQL defaults to `max_connections=100`, so raise it or lower the pool size before running both processes at full load.
> - **Worker sizing:** One default worker falls behind while ingest runs at a sustained 2,000 webhooks per second. For that load, run two `bronze worker` processes, or one with `BRONZE_DB_MAX_CONNS=100`, `BRONZE_WORKER_MAX_WORKERS=76` and `BRONZE_WORKER_DELIVERY_MAX_WORKERS=20`. These sizes have not been load-tested since deliveries got their own queue, so measure on your own hardware. With one `serve` process, either setup opens up to 150 connections, so raise `max_connections` first. Upgrading from v0.2.0: if you set `BRONZE_WORKER_MAX_WORKERS=96` on a 100-connection pool, lower it (for example to `76`) to leave room for `BRONZE_WORKER_DELIVERY_MAX_WORKERS`. A backlog delays statuses and exports but loses no events.
> - **Custom HMAC mappings:** When `mapping.entry_type` and `mapping.entry_type_map` are omitted, `refund.*` and `payment.refunded` infer `refund`, `payment.returned` infers a returned incoming `settlement` and other non-reversed debits infer outgoing `transfer`. A settled `payment.captured` counts as a sale. If the provider also sends a settled `payment.succeeded` for the same order, set `entry_type_map: {"payment.captured": "capture"}` (using the provider's original event name as the key, for example `{"CAPTURED": "capture"}` if renamed through `event_type_map`). If a completed refund has another event name and no debit direction, map it with `event_type_map` (for example `{"refund.completed": "refund.succeeded"}`). Map returns of outgoing payments to `transfer` with `direction: credit` and `status: reversed` (using `status_map` if the provider sends another status) so they reverse the outgoing transfer rather than exporting as returned sales.

### Deliveries and replay

A route sends matching canonical events to one destination. Creating and changing routes needs an API key with the `admin` scope, reading needs `read` and replaying needs `replay`. The signing secret appears once, in the response that creates or rotates it.

- **Pausing and disabling:** `POST /v1/routes/{id}/status` with `paused` or `disabled` pauses the route's pending and snoozed deliveries. An attempt already in flight may still finish. A `paused` route keeps matching incoming events and holds their deliveries in `paused` status. A `disabled` route stops matching new events, and reactivating it does not backfill them. Setting either route back to `active` resumes its paused deliveries in bounded batches. If that request fails partway, send `active` again to resume the rest.
- **Retries and dead letters:** A failed attempt is retried with exponential backoff until the route's `max_attempts` is used up. The delivery then moves to the dead letter queue (DLQ). A delivery that an open circuit breaker keeps blocking also moves there, with the reason `circuit_open_exhausted`. Every attempt stays readable at `GET /v1/deliveries/{id}/attempts`.
- **Uncertain attempts:** If a worker stops before it records a response, the attempt is recorded as `uncertain` and may be sent again. Receivers should deduplicate on `X-Bronze-Idempotency-Key`, which stays the same across attempts.
- **Destination safety:** Private, loopback, link-local and cloud metadata addresses are blocked. The check runs in `net.Dialer.Control` on every connection, after DNS resolution, so DNS rebinding cannot bypass it. Redirects are never followed. A local receiver on `localhost` is therefore rejected.

| Variable | Default | Purpose |
| --- | --- | --- |
| `BRONZE_DELIVERY_BREAKER_STORE` | `memory` | Where circuit breaker, concurrency and rate limit state lives. `memory` applies each route's limits per worker process. `postgres` coordinates them across worker replicas with PostgreSQL row locks, so a single route has a lower throughput ceiling than with `memory`. |
| `BRONZE_WORKER_DELIVERY_MAX_WORKERS` | `20` | Concurrent deliveries per worker process. Half of this value (at least 1) caps each route's `max_concurrency` (per process with `memory`, across all replicas with `postgres`), and three-quarters (at least the route cap) caps each tenant's total concurrent deliveries per process. With at least 3 delivery workers, one slow route leaves headroom for both its tenant's healthy routes and other tenants; two slow routes can fill one tenant's cap and delay a third route of that tenant, and two or more separate slow tenants can still fill a shared delivery pool. |
| `BRONZE_DELIVERY_MAX_CIRCUIT_DEFERRALS` | `10` | Open-circuit deferral at which a delivery moves to the DLQ with `circuit_open_exhausted`, counted over the delivery's lifetime (1 to 1000). Deferrals do not use up `max_attempts`. |
| `BRONZE_DELIVERY_DEFERRAL_MAX_JITTER` | `30s` | Upper bound on the random delay added to a deferred delivery (0s to 5m). |
| `BRONZE_DELIVERY_BASE_BACKOFF` | `2s` | Delay before the first retry, before jitter. |
| `BRONZE_DELIVERY_MAX_BACKOFF` | `5m` | Upper bound on the retry delay and on busy-route deferral waits. |
| `BRONZE_DELIVERY_MAX_RESPONSE_BYTES` | `4096` | Response bytes kept with each attempt (256 to 4096). |

Preview a replay before you run it. `dry_run` is required, and the preview writes nothing:

```sh
curl -sS http://localhost:8080/v1/dlq/replay \
  -H "Authorization: Bearer $BRONZE_API_KEY" -H "Content-Type: application/json" \
  -d '{"dry_run": true, "route_id": "<route-id>", "reason": "Billing receiver fixed"}'
```

Check the eligible and skipped entries, then send the same request with `"dry_run": false`. Each request handles one page of at most 100 entries. While `has_more` is true, pass `next_cursor` as `cursor` to continue. An entry whose route changed since the original delivery is skipped unless you set `"allow_revision_upgrade": true`.

Without `dlq_ids`, a replay selects only `open` entries, so running the same broad replay again does not send already-replayed entries twice. To replay one of those deliberately, name it in `dlq_ids`. Its new delivery has a fresh idempotency key, so a receiver cannot recognize it as a duplicate by key. Bronze records the API key that requested each replay.

### Master-key rotation

When rotating `BRONZE_ENCRYPTION_KEY`, bump `BRONZE_ENCRYPTION_KEY_VERSION` (for example, `1` → `2`) and keep earlier versions in `BRONZE_PREVIOUS_ENCRYPTION_KEYS="1:<previous-key>"` until all sources and routes have been re-encrypted under the new active version.

### Monthly `raw_events` partition maintenance

`public.raw_events` is range-partitioned monthly by `created_at`. Every `bronze migrate up` automatically pre-creates partitions for the current UTC month plus 12 months ahead via `public.ensure_raw_events_partitions(12)`. In long-running deployments, run `bronze migrate up` on deploy or schedule `SELECT public.ensure_raw_events_partitions(12);` as `bronze_migrator` monthly.

If receipts ever spill into `public.raw_events_default` for a month without a dedicated partition, run the transactional recovery function as `bronze_migrator`:

```sql
SELECT public.split_raw_events_default_partition('2026-03-01 00:00:00+00'::timestamptz);
```

This acquires `ACCESS EXCLUSIVE` locks on `public.raw_events` and `public.canonical_events` inside a single transaction, stages and moves matching rows out of `public.raw_events_default`, creates the monthly child partition, verifies exact row counts, revalidates the foreign key from `public.canonical_events` and restores `FORCE ROW LEVEL SECURITY` and append-only triggers on both partitions. Ingestion and normalization wait until it commits. Revalidation time grows with the size of `public.canonical_events`.

### Container usage

The container image defaults to `serve`. Reuse your persisted `.env` file rather than generating a new key on each run:

```sh
docker run --rm -p 8080:8080 --env-file .env \
  -e BRONZE_DATABASE_URL="postgres://bronze_app:bronze_app_dev@host.docker.internal:5432/bronze?sslmode=disable" \
  ghcr.io/living-metal/bronze:latest serve

docker run --rm --env-file .env \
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
