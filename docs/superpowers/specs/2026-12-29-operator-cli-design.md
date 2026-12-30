# Operator CLI, scoped access and redaction (issue #6, v0.4.0)

Status: approved, after one review by a fresh reviewer against the code. PR 1 (Access) is implemented. PRs 2 to 5 are not. Each decision is marked **[decided]** when the project owner chose it, or **[proposed]** when it is the author's call and open to correction. Unmarked text describes the code as it is today or follows from a decision.

## Intent

Someone who did not build Bronze should be able to answer "what happened to this event?" and fix it safely. Today that needs database access:

- Tenants, API keys and sources can only be created in tests.
- `GET /v1/events` cannot look up a provider's event ID.
- A repeated webhook gets HTTP 200 and leaves no record (`ingest.PersistWebhook`).
- When normalization fails, the reason is only in the River job, which River deletes after 24 hours.

Users: the on-call engineer (trace, preview, replay), the integration engineer (sources, routes, test webhooks) and the server operator (tenants, first keys, master-key rotation).

## Goals

1. A `bronze` CLI covering sources, keys, routes, traces, payload inspection, dead letters and simulated webhooks.
2. A key can do only what its scopes allow, only in its own tenant and environment, whatever client it uses.
3. Secrets, payload values and personal data stay out of logs, startup output, previews and default inspection views.
4. The master key can be rotated without downtime.
5. The whole demo (receive, deliver, fail, replay) works on a laptop.

## Non-goals

- The dashboard (issue #7). It will reuse the endpoints added here.
- Simulating a settlement period. Lamprum owns that.
- Re-running normalization after a mapping is fixed. Bronze has no such operation, and a resend is dropped as a duplicate. The trace says so. This deserves its own issue.
- A list of all failed normalizations, tenant suspension, tenant listing, per-tenant limit values, `bronze.yaml` export and personal user accounts.
- Changing how duplicates are handled. The first receipt is still the only one processed.

## Anti-goals

- A replay or apply that runs when the operator thought it was a preview.
- A trace that implies something is known when it was never recorded.
- A second, weaker path around scopes and rate limits.
- An allowlist entry that exposes more than the one service it was meant for.

## Constraints

`AGENTS.md` applies in full. In particular: merged migrations 00001 to 00004 never change; every new tenant table carries `tenant_id`, `environment` and `FORCE ROW LEVEL SECURITY` and is tested as `bronze_app`; generated files are regenerated, not edited; default builds stay Node-free; test data is synthetic. CLI output follows `docs/implementation.md`.

## Approaches

| Approach | Gain | Cost |
| --- | --- | --- |
| **HTTP API with a scoped key [decided]** | Scopes, limits and the replay record are enforced on the server. On-call needs no database credentials. Issue #7 reuses the endpoints. | New endpoints. The server must be running. |
| API plus a direct database mode | Works while the API is down. | Two paths to build and test. Database mode bypasses scopes and limits. |
| Database only | Fewest endpoints. | Ruled out: `bronze_app` can select any tenant, so a scoped key would limit nothing. |

Only three commands connect to the database directly: `tenants create`, `tenants create-key` and `secrets re-encrypt`.

The work ships as five pull requests, in this order **[decided]**. Each has its own implementation plan, and a fresh reviewer checks this design and each plan before that work starts **[decided]**.

| PR | Contents |
| --- | --- |
| 1. Access | API denies by default, `payload` scope, tenants, keys, sources, rate limits, CLI foundation |
| 2. Trace | Every receipt, failure reasons, trace, masked and full views of payloads and receiver responses |
| 3. Private destinations | The allowlist alone, with its own coverage and security reviews |
| 4. Operations | `routes`, `dlq`, `simulate` |
| 5. Rotation | `secrets re-encrypt`, the full redaction test, documentation |

---

## CLI rules for every command [proposed]

**Connection.** API commands read `BRONZE_API_URL` (default `http://localhost:8080`) and `BRONZE_API_KEY`. There is no key flag, because flags end up in shell history and process lists. The environment shown to the operator comes from the key prefix (`brz_test_` is `sandbox`, `brz_live_` is `live`). The client never follows redirects. It warns on stderr when it sends a key over plain HTTP to a host that is not loopback. It waits and retries when the server answers 429, and never retries another failed write.

**Output.** Results go to stdout. The heading, plan prompts, warnings and errors go to stderr. The heading is one line: `◎ Bronze  sandbox  events trace`. When a stream is not a terminal, or `NO_COLOR` is set to a non-empty value, that stream carries no ANSI codes. Color never carries meaning alone. `--json` prints the API's response body to stdout. On commands that receive a one-time secret, the secret field is removed first.

**Names and IDs.** Commands that take a route or source accept its UUID or its exact name. If a name matches more than one, the command stops and lists the IDs.

**Confirmation.** `routes apply` and `dlq replay` show the plan, then act only after an explicit yes:

| Situation | Behavior | Exit code |
| --- | --- | --- |
| Terminal | Show the plan, ask `[y/N]` | 0 after yes, 3 after no |
| `--yes` | Show the plan, then act | 0 |
| `--dry-run` | Show the plan, change nothing | 0 |
| Not a terminal, no `--yes` | Show the plan, change nothing, say so on stderr | 3 |
| Nothing to change | Say so, never ask | 0 |

"Terminal" means both stdin and stderr are terminals. `--yes` with `--dry-run` is an error. Any failure exits 1. Exit code 3 stops a script from treating an unconfirmed plan as a completed one.

**One-time secrets.** API keys and route signing secrets are shown once by the server. Every command that receives one requires `--secrets-out <file>` and never prints it. The file is created before the change is made, with mode 0600, and the command fails if it already exists. Each secret is appended as one JSON line (`type`, `id`, `name`, `secret`) as soon as it arrives, so a later failure loses nothing already received. If the change is refused and nothing was written, the empty file is removed.

If the connection drops before the answer arrives, the change may have happened and its secret is lost. The command then exits 1, says so, names the object and gives the recovery step: revoke the key, or rotate the route's secret.

**Secrets as input.** A provider's signing secret comes from `BRONZE_SOURCE_SECRET` or from stdin with `--secret-stdin`, never from a flag.

---

## PR 1: Access

### API denies by default

`requiredScopeForAPIRequest` currently treats an unknown path as public. Change it so any `/v1/` path needs a key unless it is listed as public. `POST /v1/ingest/{source_id}` is the only public `/v1/` path, because the provider signature authenticates it. A path with no rule needs `admin`. A test walks every operation in the OpenAPI document and fails if one has no explicit scope rule.

### Scopes

Add a `payload` scope. It guards raw routes here and full views in PR 2. `admin` implies `read`, `ingest` and `replay`, and does **not** imply `payload` **[decided]**. Existing admin keys therefore gain nothing on upgrade. The `api_keys.scopes` check constraint changes in a new migration. Its rollback removes `payload` from every key, and revokes keys that held nothing else, because the old constraint rejects them.

**Raw routes need `payload` too [decided].** A route with `payload_mode: raw` sends the full original body, so without this rule any `admin` key could read payloads by pointing a raw route at its own URL. A key needs `payload` as well as `admin` to:

- create a route in raw mode, or switch one to raw mode
- change the destination of a raw route

The server checks this inside the update, after it locks the route, and answers 403 naming the missing scope. Existing raw routes keep sending. An existing admin key that manages raw routes, including one used in CI, must be replaced with a key that has both scopes. The release notes say so.

### Tenants and first keys (direct database, `BRONZE_MIGRATOR_DATABASE_URL`)

```
bronze tenants create --slug acme --name "Acme"
bronze tenants create-key --tenant acme --environment sandbox --name ops --scopes admin --secrets-out ops.jsonl
```

`tenants create-key` may grant any scope, including `payload`. It is also the way back in when a tenant has no usable admin key. `bronze_migrator` gets an INSERT-only policy on `api_keys` for this.

### Keys (API, `admin`)

| Endpoint | Command |
| --- | --- |
| `POST /v1/api-keys` | `bronze keys create --name --scopes [--expires-in 90d] --secrets-out` |
| `GET /v1/api-keys` | `bronze keys list` |
| `POST /v1/api-keys/{id}/revoke` | `bronze keys revoke <id>` |

- A key can grant only scopes it holds itself. An admin key cannot create a `payload` key unless it was given `payload` too **[proposed, follows from the scope decision]**.
- A new key cannot expire later than the key that created it.
- An admin key may revoke any key in its tenant and environment, including itself.
- Each key records which key created it (`created_by_key_id`, empty when it came from `tenants create-key`), and the list shows it. After a leak, the operator can find the keys it minted.
- Keys expire only when asked to. The list shows `never`.
- The list never returns the salt or hash. It leaves out `last_used_at`, which nothing records today.
- Bronze identifies keys, not people. The documentation recommends one key per person.

### Sources (API: `read` to view, `admin` to change)

| Endpoint | Command |
| --- | --- |
| `POST /v1/sources` | `bronze sources create --name --provider [--config file.json] [--replay-window 5m]` |
| `GET /v1/sources`, `GET /v1/sources/{id}` | `bronze sources list`, `get` |
| `PATCH /v1/sources/{id}` | `bronze sources update` (name, config, replay window) |
| `POST /v1/sources/{id}/status` | `bronze sources pause`, `resume`, `disable` |
| `POST /v1/sources/{id}/rotate-secret` | `bronze sources rotate-secret` |
| `DELETE /v1/sources/{id}/secondary-secret` | `bronze sources finish-rotation` |

- The provider issues the signing secret, so the caller supplies it on create and rotate. No response ever contains it.
- Rotation keeps the previous secret valid until `finish-rotation`. Rotating again before that would silently drop a secret the provider may still use, so it is refused with 409.
- The adapter validates `config` before it is saved. The provider cannot change after creation.
- Create prints the ingest URL.
- Names are unique per tenant and environment, checked on the server when a source is created or renamed.
- Every change must update `updated_at`, because the ingest cache and the check at persist time depend on it.
- A paused source is not served from the ingest cache. Today a cached paused source keeps answering 503 for up to 60 seconds after it is resumed.
- **Changing how the event ID or event type is read** is refused with 409 while any receipt from that source is still queued. The normalizer reads the current config and rejects a receipt whose ID or type no longer matches what intake stored, and nothing can recover it. The update locks the source row, which holds off new receipts, then counts that source's unfinished normalization jobs. On a busy source, pause it first. Other config changes have no such limit.
- A disabled source answers 404 and a paused one 503, as they do today.

### Rate limits

A token bucket per tenant and environment, in memory, using `golang.org/x/time/rate`.

| Variable | Default | Applies to |
| --- | --- | --- |
| `BRONZE_TENANT_API_RATE_LIMIT` | 50 per second, burst twice that | Every authenticated API request, except listing and revoking keys with an `admin` key |
| `BRONZE_TENANT_INGEST_RATE_LIMIT` | 0, meaning off **[decided]** | Webhooks, counted only after the signature is verified |

Over the limit, the server answers 429 with `Retry-After`. Counting only signed webhooks stops forged traffic from using up a tenant's limit. Sandbox and live have separate buckets, so a test burst cannot affect live intake. Limits apply per `serve` process, so two processes allow twice the rate. The documentation says so. The global `BRONZE_MAX_CONCURRENT_INGEST` limit stays.

All keys of a tenant and environment share one bucket, so a leaked key can use it up. `GET /v1/api-keys` and `POST /v1/api-keys/{id}/revoke` therefore skip the limit when the key holds `admin`. `POST /v1/api-keys` stays limited, so a leaked admin key cannot create keys without a limit.

---

## PR 2: Trace

### Record every receipt [decided]

New append-only table `raw_event_duplicates`: ID, tenant, environment, source, external event ID, received time, request ID and body SHA-256. It never holds a body. `PersistWebhook` inserts one row in its existing transaction when deduplication finds a match. If that insert fails, the request fails and the provider retries, so an acknowledged duplicate is always a recorded one.

The trace compares body hashes with `raw_events.payload_sha256` when it is read, so intake does no extra work. A different body is reported and never processed.

Events received before this release have no record of repeats. `raw_event_dedup` gains `duplicates_recorded BOOLEAN NOT NULL DEFAULT false`, and the new code inserts `true`. When it is false, the trace says earlier repeats were not recorded. Rows written by an old process during a rolling upgrade also get `false`.

The flag cannot see a repeat that an old process receives during the rollout. The trace therefore says "no repeats recorded", never "received once", and the release notes tell operators to replace every old `serve` process before relying on it. The same applies after a rollback.

New tables store the source ID and external event ID, and reference `raw_event_dedup` by its key `(tenant_id, source_id, external_event_id)`. That key has no environment, so each table also has the usual scoped foreign key to `sources`. None references `raw_events`, because a foreign key to the partitioned table would break `split_raw_events_default_partition`.

The readiness check gains the new column and tables. Without this, a new `serve` on a database that has not been migrated would report ready and fail every webhook.

### Record why normalization failed

New table `normalization_failures`, one row per receipt, replaced on each failed attempt: a reason code, an optional field, an optional problem, an optional configured path, the attempt number and limit, whether the job was given up, and the time.

- **Code:** one per known error class (`unparseable_payload`, `invalid_payload`, `invalid_source_config`, `unknown_provider`, `invalid_event`, `invalid_ledger_entry`, `amount_overflow`), plus `internal_error` for everything else.
- **Field, problem, path:** for example `amount_minor`, `missing`, `$.data.amount`. The problem is one of `missing`, `wrong_type`, `invalid`, `unmapped`. The path comes from the source's mapping, never from the payload. The custom HMAC mapping errors and the Stripe field errors supply these through one typed error. Other errors carry only a code.
- **When:** after every failed attempt, in its own transaction once the failed one has rolled back. It uses a fresh context, because a timed-out job's context has already expired. A job is canceled only after its reason is saved.
- **Logs:** the normalizer currently logs the full error and gives it to River, and some of those errors quote payload values. Every error is converted to the safe reason at the single point where the normalizer returns, so later error paths are covered too.

### Trace endpoint

`GET /v1/traces` needs `read` and exactly one of `external_event_id` or `canonical_event_id`. `source_id` is optional. Deduplication is per source, so one provider event ID can match several sources. The response has one entry per source, or 404 when there is none.

Each entry holds:

- the receipt: IDs, source, provider event type, time, request ID and body hash
- the duplicates: total, number with a different body, whether repeats were recorded from the start, and the first 100
- normalization: `normalized` with the canonical event's metadata; `failed` with its reason when the job was given up; `failing` with the latest reason and attempt count; or `no_result` when there is neither, which means it is waiting or it failed before this release
- the deliveries: total and up to 100, each with its route, status, attempts and replay details
- full views of the payload or a receiver's response: key ID, reason and time

Every list that is cut off reports its total. The response never contains payload values, canonical `data` or receiver responses.

The API reports receipts as `accepted` or `deduplicated`. The CLI adds the status Bronze answers in each case. Bronze cannot know whether the provider received that answer, so when there are repeats the CLI adds: "A repeat can mean the provider never got the first answer." For a failed normalization it adds that fixing the mapping helps new webhooks only, because this one cannot be run again.

```
$ bronze events trace evt_017
◎ Bronze  sandbox  events trace

evt_017  payment.succeeded  ch_017

Receipts
  10:00:01  accepted      202
  10:00:02  deduplicated  200  duplicate 1, same body

Delivery del_021 to Billing
  10:00:03  attempt 1  failed        503
  10:01:03  attempt 2  acknowledged  204
```

Times are UTC, and the real output includes the date. IDs are shortened here for reading; the CLI prints them in full. `acknowledged` never becomes `booked` or `completed`. `bronze events trace --event <canonical-uuid>` starts from the ID shown by `bronze dlq list`. `bronze events list` exposes the existing `GET /v1/events` filters.

### Payload views [decided]

**Masked, `read`:** `GET /v1/receipts/{raw_event_id}/payload`, or `bronze events payload evt_017`. One masker (`internal/redact`) applies these rules:

- The document's structure is kept. A field name is shown only when it is 1 to 40 letters, digits, `_` or `-`, starts with a letter or `_`, and has no more than two digits in a row. Some payloads use emails, IBANs or phone numbers as keys. **Known limit:** a payload that uses people's names as keys, such as `jane_doe`, still shows them. Hiding every unknown field name would also hide the wrong mapping this view exists to reveal.
- A value is shown only when its field name is on the safe list **and** the value has the expected shape. Everything else becomes `[masked string]`, `[masked number]` or `[masked boolean]`. `null` is shown.
- Everything under `metadata` is masked, because customers choose those names and values.
- A body that is not valid JSON is shown only as its type and size.

| Safe fields | Expected shape |
| --- | --- |
| `id`, `event_id`, `payment_intent`, `charge`, `latest_charge`, `refund`, `balance_transaction` | a UUID, or a lowercase prefix, `_`, then letters, digits or `_` with at least one digit (`evt_017`), up to 128 characters |
| `object`, `type`, `event_type`, `status`, `direction` | lowercase words joined by `_` or `.`, up to 64 characters |
| `amount`, `amount_minor`, `amount_received`, `amount_captured`, `amount_refunded`, `fee`, `net` | integer |
| `currency` | three letters |
| `created`, `created_at`, `occurred_at`, `timestamp` | integer up to 13 digits, or RFC 3339 |
| `livemode`, `captured`, `refunded`, `paid` | boolean |
| `api_version` | date with an optional suffix |

Unknown fields are masked, so a new provider field is private until someone adds it to the list.

**Full, `payload` scope:** `POST /v1/receipts/{raw_event_id}/payload/unmask` with a required reason of 1 to 512 characters, or `bronze events payload evt_017 --unmask --reason "..."`. It is a POST because it writes a record. New append-only table `payload_views` stores the key ID, receipt, reason and time. The record commits before the body is returned, and if it cannot be saved the body is not returned. The response has `Cache-Control: no-store`, and returns the body as text, or as base64 when it is not UTF-8.

### Receiver responses [decided]

`GET /v1/deliveries/{id}/attempts` returns up to 4,096 bytes of the receiver's response to any `read` key, and receivers often echo customer data. It now passes through the same masker, which changes a v0.3.0 response. The stored value does not change.

A `payload` key can read the stored response through `POST /v1/deliveries/{id}/attempts/{number}/response/unmask`, with the same required reason, record and response rules as a full payload view. `payload_views` therefore also stores the delivery attempt, which is empty for webhook bodies.

`bronze events response <delivery-id> --attempt 1` shows the masked response, and `--unmask --reason "..."` the full one.

**Transport errors.** Some Go HTTP errors quote what the receiver sent. Today that text reaches `error_message`, the dead letter and debug logs. Every error that is not a known network failure becomes one fixed message.

---

## PR 3: Private destinations [decided]

`BRONZE_DELIVERY_ALLOWED_PRIVATE_DESTINATIONS`, empty by default, for example `127.0.0.1/32:9000,10.20.0.0/24:8443,::1/128:9000`. It is read by `serve` (to validate routes) and `worker` (to send), and only the server operator can set it.

- Every entry is an address range **and a port**. An address alone would also open Postgres and anything else on that host.
- An entry must lie inside loopback, RFC 1918, `100.64.0.0/10` or `fc00::/7`. Anything else, or a malformed entry, stops startup.
- These stay blocked even inside a listed range: `100.100.100.200`, `fd00:ec2::/32` (AWS metadata and EKS credentials), `fd20:ce::254` and the metadata host names. Link-local, multicast, unspecified and reserved ranges cannot be listed at all.
- The rule is one function used by both route validation and the dialer. The dialer's check runs on every new connection after DNS resolution and compares the actual address and port.
- `localhost` names are accepted only when a loopback entry exists for that port.
- Redirects stay off, proxies stay off and the message a tenant sees still omits the resolved address.
- `serve` and `worker` log the configured entries once at startup.
- Entries apply to every tenant on the server. The documentation says plainly that any tenant's admin can target them.

**Tests must cover:** each permitted range at, just inside and just outside its edges; right address with wrong port and the reverse; IPv4-mapped IPv6, zoned, decimal and octal address forms; every always-blocked address inside a listed range; DNS that returns a mix of allowed and blocked addresses, or changes between checks; redirects from an allowed host to a blocked one; an empty list behaving exactly as today; a real delivery to a local receiver; and a fuzz test asserting that no address outside a listed entry is ever permitted when it is forbidden today.

**Review:** two fresh reviewers, one for test coverage and one for security, before the pull request opens **[decided]**. `SECURITY.md` and `AGENTS.md` are updated in the same change.

---

## PR 4: Operations

### `bronze.yaml` and `bronze routes`

`bronze routes list`, `get`, `apply`, `pause`, `resume`, `disable` and `rotate-secret` use the existing endpoints.

```yaml
version: 1
environment: sandbox
routes:
  - name: billing
    destination_url: https://billing.example.com/hooks
    filter:
      event_types: ["payment.*"]
    max_attempts: 5
```

```
$ bronze routes apply -f bronze.yaml
◎ Bronze  sandbox  routes apply

billing      update       max_attempts 10 → 5
warehouse    create
crm          no change    paused
old-billing  not in file  left running

Apply 1 create and 1 update? [y/N]
```

- Routes on the server that are not in the file keep running and are reported **[decided]**.
- The file covers routes only. It cannot hold sources, secrets or a route's status. A route paused during an incident stays paused after the next deploy.
- `environment` is required, and apply stops if it differs from the key's environment. This stops a sandbox file from being applied to live.
- Unknown fields and unsupported versions are errors.
- Routes match by exact name. Apply changes nothing if a name appears twice in the file, or if a name in the file matches two routes on the server.
- The server refuses to create or rename a route to a name already used in that tenant and environment (409), checked under a lock **[proposed; v0.3.0 allows it]**. Without this, two applies running at once would create the route twice and deliver every event twice. Existing duplicates stay.
- `PATCH /v1/routes/{id}` gains an optional `expected_revision`, which apply always sends. A route changed since the plan was shown is refused, not overwritten.
- Renaming a route in the file creates a new one.
- An omitted setting takes its default, and the plan shows the change. Comparison uses `routing`'s own defaults and filter normalization, so an unchanged file produces no new revision.
- A plan that creates a raw route or changes where one sends needs a key with `payload`. The server refuses it otherwise.
- `--secrets-out` is required when the plan creates a route, and is checked before anything changes.
- The plan masks query values in destination URLs, which can hold tokens.
- Routes are changed one at a time. On an error, apply stops, reports what was done and what was not, and exits 1. Running it again continues.
- `routes rotate-secret` keeps one previous secret, so a second rotation drops the older one. If a previous secret is still in use, the command says when it was replaced and asks first (`--yes` in scripts).
- YAML uses `go.yaml.in/yaml/v3`, a new direct dependency.

### `bronze dlq`

`bronze dlq list` and `get` use the existing endpoints. `bronze dlq replay` takes `--route`, `--event`, `--id`, `--from`, `--to`, `--allow-revision-upgrade` and a required `--reason`.

1. It previews until it has 100 eligible entries or reaches the end.
2. It shows the environment, filter, eligible count, and skipped count by reason. If more entries match, it says so.
3. After confirmation, it replays exactly the previewed IDs.

An explicit ID selects an entry even if it was already replayed, and a route can change while the prompt waits. `POST /v1/dlq/replay` therefore gains an optional `previewed` list (at most 100 pairs of entry ID and target revision), and the CLI always uses it. The server replays an entry only if it is still open and its route is still active on that revision. Otherwise it is skipped as `already_replayed`, `route_not_active` or `route_changed_since_preview`. The CLI therefore cannot replay the same entry twice; the API still can.

If fewer deliveries are queued than were confirmed, the CLI shows both counts with the reasons and exits 1. After a preview it never prints a success message. The final message says deliveries were queued, not delivered.

### `bronze simulate`

```
$ bronze simulate stripe payment_intent.succeeded --source <id> --duplicates 1
◎ Bronze  sandbox  simulate

scenario  payment_intent.succeeded  seed 7f3a  2 receipts
evt_sim_7f3a_1  accepted      202
evt_sim_7f3a_1  deduplicated  200  duplicate 1

Next: bronze events trace evt_sim_7f3a_1
```

- It signs a synthetic webhook with the source's secret and sends it to the real ingest endpoint. It needs a `read` key to look up the source.
- It refuses a `live` key.
- **Stripe:** `payment_intent.succeeded`, `payment_intent.payment_failed` and `charge.refunded`, from embedded synthetic templates.
- **Custom HMAC:** `bronze simulate custom --body file.json` signs the file as it is, following the source's signature settings.
- `--duplicates N` (0 to 100) resends each event.
- `--out-of-order` (Stripe only) sends one payment's created, succeeded and refunded events newest first. Their timestamps keep the true order.
- `--seed` repeats a run with the same IDs. Otherwise the seed is random and printed.
- Any response other than 202 for a first receipt or 200 for a duplicate exits 1. With a reused seed, 200 for a first receipt is expected and reported as deduplicated.
- It confirms receipts only, and points to the trace for the rest.

---

## PR 5: Rotation and the final redaction test

`bronze secrets re-encrypt` needs both database URLs (the migrator lists tenants, `bronze_app` updates rows under RLS) and the encryption key variables. It covers primary and secondary secrets of all sources and routes, for every tenant including suspended ones, in both environments.

```
$ bronze secrets re-encrypt
sources  12 of 12 on key version 2
routes    8 of 8 on key version 2

No stored secret uses key version 1.
Remove it only when every serve and worker process has version 2 active.
```

- It refuses to run if a configured key has a higher version than the active one. Run too early, it would move every secret back to the old key. To return to an older key, add it under a new version number.
- It works in batches with row locks while Bronze runs, and is safe to run again.
- It counts again at the end. If anything remains on another version, or cannot be decrypted, it names the source or route ID and exits 1. It reports a version as unused only when the count is zero.

**Safe order.** The README's current instruction can fail during a rolling restart: a process on the old settings cannot read a secret saved with the new key. The documented order becomes:

1. Add the new key to `BRONZE_PREVIOUS_ENCRYPTION_KEYS` on every process and restart them. The setting already accepts a newer version.
2. Make it the active key everywhere, keep the old one in the previous list and restart.
3. Run `bronze secrets re-encrypt`.
4. Remove the old key.

**Redaction test.** One test sends canary values (a signing secret, an API key, an email, a card-like number and a name) through intake, a failed normalization, a delivery whose receiver echoes them, a replay preview, a trace, a masked payload view, `routes apply` and `simulate`. It asserts none appear in logs at debug level, stdout, stderr or startup output. PRs 1 to 4 each add the cases for what they build. PR 5 completes the list and checks it against every command and endpoint.

**Documentation.** The README gets a quick start from clone to replay with a local receiver. `docs/implementation.md` gets the new commands and exit codes. The API version and the delivery `User-Agent` become 0.4.0.

---

## How this meets the issue's exit evidence

| Evidence | Proof |
| --- | --- |
| A scoped operator can inspect and replay only permitted work | API tests with every scope against every operation, across tenants and environments; RLS tests on each new table |
| CLI output follows `docs/implementation.md` | Tests of each command with a terminal, a pipe, `NO_COLOR` and `--json`; a test that no preview path prints a replay success |
| Redaction fixtures verify nothing leaks | The canary test above |

## Known effects on existing tests

- `internal/db/rls_integration_test.go` rolls back a fixed number of migrations. Each new migration changes that count, so the tests should roll back to a named version.
- `make test-rls` selects tests by name prefix. New database tests must match the pattern or extend it, or CI skips them silently.

## Left to the builder

File layout inside packages, SQL, pagination details, table spacing, exact help text, the internal shape of the API client and the token bucket's cleanup.
