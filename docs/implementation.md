# Bronze · Developer surfaces

The `tenants`, `keys` and `sources` commands work as described under [Operator commands](#operator-commands). All other examples are design proposals. Confirm the name before fixing identifiers in public contracts. A later rename of API headers or key prefixes will require a compatibility plan.

| Surface | Working identifier |
| --- | --- |
| Product page | `livingmetal.dev/bronze` |
| Repository and Go module | `github.com/living-metal/bronze` |
| OCI image | `ghcr.io/living-metal/bronze` |
| Command | `bronze serve`, `worker`, `migrate`, `tenants`, `keys`, `sources`, `simulate`, `routes`, `dlq` |
| Configuration | `bronze.yaml` |
| Postgres roles | `bronze_migrator`, `bronze_app` |
| Request headers | `X-Bronze-Signature`, `X-Bronze-Timestamp`, `X-Bronze-Delivery-Id`, `X-Bronze-Idempotency-Key` |
| Redacted key examples | `brz_test_…`, `brz_live_…` |
| Hosted intake | Defer. Reserve service naming for a separate product decision. |

## Operator commands

| Command | Connects to | Needs |
| --- | --- | --- |
| `bronze tenants create`, `create-key` | PostgreSQL | `BRONZE_MIGRATOR_DATABASE_URL` |
| `bronze keys create`, `list`, `revoke` | API | A key with `admin` |
| `bronze sources list`, `get` | API | A key with `read` |
| `bronze sources create`, `update`, `pause`, `resume`, `disable`, `rotate-secret`, `finish-rotation` | API | A key with `admin` |

- **stdout** carries only the result: a table or a short sentence. With `--json`, the `keys` and `sources` commands print the API's answer as one line instead, without the one-time key.
- **stderr** carries the heading, warnings, the hint for the next page and errors. The heading names the environment and the command, for example `◎ Bronze  sandbox  keys create`. `tenants create` has no environment to show.
- **Exit code** is 0 on success and 1 on any failure.
- **Color** is not used yet, so `NO_COLOR` and pipes change nothing.
- **Secrets:** A new key goes only to the `--secrets-out` file. A signing secret comes from stdin or `BRONZE_SOURCE_SECRET`, never from a flag.
- **Uncertain results:** If a change to a key or source was sent but no clear answer came back, the error says that it may have been applied and what to check. The commands repeat a request only after HTTP 429.

## Terminal

Use `(@) Bronze` or `◎ Bronze` once in interactive startup. Put the command and environment before results. Use plain text in pipes and honor `NO_COLOR`. Preserve machine-readable output on stdout and send diagnostics to stderr. Keep secrets, signatures and payloads out of startup output.

| Context | Label | ANSI SGR | Color-independent cue |
| --- | --- | --- | --- |
| serve | ready | 32 | environment and state |
| serve | accepted | 36 | event ID |
| simulate | scenario | 34 | seed and receipt count |
| simulate | deduplicated | 39 | original ID and duplicate receipt number |
| dlq replay | preview | 33 | dry-run label, eligible and skipped counts |
| dlq replay | failed | 31 | reason and next check |
| Any | end of styled span | 0 | restore terminal defaults |

Terminal colors belong to the operator. Use simple labels in a low-contrast theme. Show environment, filter and affected count before a replay. Never print a successful replay message after a preview.

## Event inspector

Open the [event inspector example](https://assets.livingmetal.dev/brand/shared/templates/example.html). In a Vite app, load the family’s fonts, this product’s theme and the component stylesheet once. Apply status with a text label, for example `<span className="status" data-status="accepted">accepted</span>`. Change `data-theme` on the document root. Preserve the user’s choice in the host application.

| Label | Token | Meaning and next detail |
| --- | --- | --- |
| accepted | info | Recorded locally. Show receipt time. |
| deduplicated | muted | Matches an existing event. Link its ID. |
| delivered | success | Receiver acknowledged the attempt. Show HTTP code and time. |
| snoozed | warning | Retry deferred. Show next scheduled time. |
| circuit_open | warning | Route paused. Show scope and next probe. |
| dlq_open | error | Requires review. Show last failure and preview eligibility. |

Use `--lm-key`, `--lm-string` and `--lm-number` for JSON. Apply `--lm-removed` with a strike and `--lm-added` with an underline. Keep both payload labels visible and describe changes in words for screen-reader users. Redact sensitive fields before display or copying. Use a status region for completed actions, separate from a scrolling event stream.
