---
name: Bronze
portfolio: Living Metal
repo: https://github.com/living-metal/bronze
archive_repo: https://github.com/living-metal/bronze-archive
domain: livingmetal.dev/bronze
repo_status: proposed
priority: P0
---

# Project brief — Bronze, a financial webhook hub with a delivery history

Living Metal · P0 · Flagship · Go, PostgreSQL and River · 16 December 2026

## Summary

Bronze gives a payments engineer one place to trace a webhook from the signed request through each delivery attempt. Start with a sale the provider sent twice. Billing failed on the first attempt and acknowledged the second. The operator should be able to point to exactly one recorded sale, see both responses and say where the evidence ends.

**Problem.** A support ticket says a customer was charged twice. The provider shows two requests. A worker log shows two attempts. Counting either set as sales gives the wrong answer. Worse, a receiver can accept work and fail later. The operator needs separate evidence for receipt, normalization, delivery and the receiver’s business action.

## Goals and non-goals

**Goals**

- Verify the original request, store it durably and queue processing in the same transaction.
- Normalize supported payment events while preserving raw provenance and exact amounts.
- Route to multiple destinations independently. Record failures, retries and authorized replays.
- Let an on-call engineer reconstruct the history from the CLI or a self-hosted dashboard.

**Non-goals**

- Certifying that a downstream service booked an entry or processed a sale exactly once.
- Fetching missing provider history, reconciling a bank statement or maintaining customer balances.
- Simulating a settlement period. Keep a quick, single-webhook smoke test in the Bronze CLI.

## Users and use cases

| User | Use case |
| --- | --- |
| Integration engineer | Send a signed test request and confirm its canonical form before enabling a route. |
| On-call engineer | Isolate a failing subscriber, inspect prior attempts and retry a bounded selection. |
| Finance operations analyst | Supply a receipt ID and a delivery timeline to the person checking the ledger. |

## MVP scope and the receipt contract

Bronze will be built in a new `github.com/living-metal/bronze` repository. The [archived prototype snapshot](https://github.com/living-metal/bronze-archive/tree/eb74d33849021870182f1261452472e33f63bb1b) already proved ingestion, queued processing, Stripe and custom HMAC adapters, canonical records, local financial projections and route management. The next useful demonstration is the delivery path from [phase 3](https://github.com/living-metal/bronze-archive/issues/11). The following table separates archived baseline behavior from the work to prove next. Milestone numbers identify scope. They do not establish that a release has shipped.

| Step | Contract | Status |
| --- | --- | --- |
| Receive | Verify the original bytes at `POST /v1/ingest/{source_id}`. Reject a bad signature before processing. | Existing path |
| Accept | Commit the deduplication key, raw event and River job together. Return 202 with the internal raw ID. | Existing path |
| Repeat | An accepted tenant, source and external event ID yields 200 with `duplicate`. Keep one raw event. | Existing path |
| Normalize | Retain the raw link, append financial facts and update the transaction projection under its transition rules. | Existing path |
| Deliver | Snapshot applicable routes, enqueue one logical delivery per destination and record every attempt. | Next proof |
| Recover | Exhaust a bounded retry policy, preserve the failing record and allow an authorized, traceable replay. | Planned |

**Outputs.** Keep an intake count by outcome, a stable raw ID, a canonical event and a per-destination history. Show response status, time, attempt number and next action. Keep bodies and secret material out of ordinary logs. Preserve a receiver’s business reference only if the receiver supplies it independently.

### Demo to build first

1. Configure a synthetic source and a Billing route. Use an injected test transport that returns 503 once and 204 thereafter. Keep production destination restrictions enabled.
2. Sign the same USD 24.50 sale twice with provider event `evt_017` and object `ch_017`. Capture 202 and 200. Query the store for one raw event and one canonical sale.
3. Let the first worker record the 503. Restart it before the scheduled retry. Advance the test clock and show Billing’s 204 on attempt two of `del_021`.
4. Open the trace. Point to the two inbound outcomes, the single sale, the two attempts and the acknowledgement. Ask whether Billing posted the sale. The trace leaves that question open.
5. Add a permanently failing destination. Exhaust its budget and replay just that destination. Verify the original successful Billing history has no new attempts.

The human-readable IDs in [Payout 17](../../payout-17/README.md) are fixture aliases. Map generated internal IDs back to them in tests. Keep the existing storage types.

## Transaction and failure boundaries

Place durable handoffs on either side of normalization. For a new receipt, write the raw event and its processing job together. For a processed event, commit canonical changes and the planned delivery work together. Enforce uniqueness at the database boundary so concurrent workers converge on one logical record. Keep network I/O outside these transactions.

A worker may die after the receiver performs work and before Bronze records the response. Surface the uncertain outcome and reuse a stable logical delivery key on retry. A receiver that wants to suppress repeated effects must persist its own decision for that key. Preserve replay actor, reason and parent ID separately from the attempt number.

The local `ledger_entries` table records normalized financial facts. The `transactions` projection summarizes the event history under Bronze’s transition rules. Add a portable observation export using [Beryl](../Beryl/BRIEF.md). The account owner’s ledger remains the independent source for postings. Send history recovery questions to [Alnico](../Alnico/BRIEF.md) and settlement discrepancies to [Hematite](../Hematite/BRIEF.md).

## Architecture and tech stack

```text
signed request → chi / Huma → verification → PostgreSQL
                                           raw event + River job
                                                    ↓
                     financial projection ← canonical worker
                                                    ↓
                          per-route work → delivery attempts → receiver
                                                    ↓
                                  inspection API → CLI / embedded UI
```

| Layer | Choice | Why |
| --- | --- | --- |
| Runtime | Go, Cobra, one Bronze binary | Operate the server, workers and migrations from one distribution. |
| HTTP | chi, Huma, OpenAPI 3.1 | Keep ingestion and operator APIs documented together. |
| Storage | PostgreSQL 16+, pgx, sqlc, goose | Make constraints, transactions and migrations reviewable. |
| Isolation | Scoped database roles and row-level security | Exercise tenant and environment boundaries on reads and writes. |
| Work | River on the same PostgreSQL database | Insert durable work inside the application transaction. |
| Operator UI | Planned Vite, React and TypeScript build embedded in Go | Inspect a trace without a separate frontend deployment. |
| Verification | Go integration tests and k6 | Test rollback and recovery separately from throughput. |

### Reliability test design

Create a manifest of unique input IDs and intended duplicates before each run. Kill the worker before commit, after commit and after the test receiver accepts a request. On restart, join accepted IDs to raw records, processing outcomes and expected routes. Count missing, extra, still pending and deliberately failed records separately. A quiet queue alone proves very little.

Keep a second tenant with identical provider IDs in the test. Repeat with the wrong environment, expired signatures, oversized bodies, an out-of-order status and a paused source. Assert the intended response and the absence of unintended durable changes.

## Zero-cost operations plan

- Run PostgreSQL and the application locally. Use a disposable database with role separation for integration tests.
- Sign synthetic payloads with temporary test keys. Stub downstream replies in the test process. No payment account is necessary.
- Run the published benchmark profile on available hardware. Record machine, connection mode, concurrency, data size, worker count and test duration alongside every result.

## Milestones and roadmap to v1.0.0

Allow **12 remaining developer-weeks** at 8–10 hours per week. The phase order follows the [archived prototype roadmap](https://github.com/living-metal/bronze-archive/blob/eb74d33849021870182f1261452472e33f63bb1b/docs/ROADMAP.md). The time allocation is a planning estimate for this packet.

| Target | Work | Exit evidence |
| --- | --- | --- |
| Baseline · v0.1.0 | Recheck transactional intake and isolation. | Rollback leaves no orphan job. Repeated requests yield one raw event. |
| Baseline · v0.2.0 | Recheck adapters and projection behavior. | At least 25 fixtures cover supported mappings and state transitions. |
| Weeks 1–4 · v0.3.0 | Complete constrained, signed delivery, retries, dead letters and replay. | The two-destination demonstration survives a restart. |
| Weeks 5–6 · v0.4.0 | Finish operator CLI, credentials, rotation and redaction. | A scoped operator can inspect and replay only permitted work. |
| Weeks 7–9 · v0.5.0 | Embed the operator dashboard. | A new operator finds the failed attempt from the event ID. |
| Weeks 10–12 · v1.0.0 | Exercise upgrades, benchmark, harden and document. | Publish reproducible results and resolve release blockers. |

## Success criteria and portfolio signals

**v0.3.0 is done when** every accepted fixture has an explainable outcome, the retry is visible after restart and replay cannot silently duplicate another destination’s work.

**v1.0.0 release gate.** Treat 2,000 sustained and 5,000 burst webhooks per second, co-located ingestion p95 below 15 ms and zero lost accepted events across tested restarts as repository targets. Measure with workers actively draining. Report remote or pooled database results separately, including failures and backlog. Rehearse the v0.5.0 to release candidate to v1.0.0 migration and close all P0 and P1 release blockers.

**What a hiring manager sees**

- A transaction boundary demonstrated by deliberately interrupting the write.
- An honest explanation of delivery uncertainty and receiver idempotency.
- A load report whose counts reconcile to the test inputs.

## Risks and open questions

| Risk | Mitigation |
| --- | --- |
| A route changes between attempts. | Record the route revision and require explicit approval to target a replacement. |
| One failing consumer delays healthy consumers. | Bound concurrency and retries per destination. Measure backlog by route. |
| Raw payloads leak into logs or replay previews. | Default to metadata, restrict raw access and run redaction fixtures. |
| A newer state masks an older financial fact. | Preserve the append-only history and test projection order independently. |

**Open question.** When an operator disables a route with pending deliveries, should those deliveries pause or finish? Test both policies against incident recovery and document the choice before enabling bulk replay.

**Implementation references** · [Archived Bronze ingestion service](https://github.com/living-metal/bronze-archive/blob/eb74d33849021870182f1261452472e33f63bb1b/internal/ingest/service.go) · [Stripe webhook guidance](https://docs.stripe.com/webhooks) · [River](https://riverqueue.com/docs) · [PostgreSQL row security](https://www.postgresql.org/docs/16/ddl-rowsecurity.html)

[Suite overview](../../living-metal-overview.md) · [Flagship build guide](../../flagship-build-guide.md) · [Payout 17](../../payout-17/README.md)
