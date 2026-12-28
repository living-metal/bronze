## Summary
<!-- Briefly describe what this PR changes and why. -->

## Linked issue
<!-- Use "Closes #<number>" when this PR completes an issue, or "Refs #<number>" for partial progress. -->
Refs #

## Type of change
- [ ] `feat` — New capability or endpoint
- [ ] `fix` — Bug fix
- [ ] `docs` — Documentation only
- [ ] `refactor` — Internal restructuring without behavior change
- [ ] `test` — Tests or synthetic fixtures
- [ ] `ci` / `chore` — Tooling, CI/CD or repo maintenance
- [ ] `security` — Security hardening or vulnerability fix

## Verification
<!-- Describe the commands and tests you ran locally. -->
- [ ] Ran `make ci` (`fmt-check`, `lint`, `test-race`, `build`)
- [ ] Added or updated automated tests

## Financial and security invariants
- [ ] Whole-cent `int64` / `BIGINT` amounts + ISO-4217 currency only (no floats)
- [ ] Tenant and environment isolation (`FORCE ROW LEVEL SECURITY` under `bronze_app`) preserved
- [ ] Constant-time signature checks and `net.Dialer.Control` SSRF guards preserved (if applicable)
- [ ] No secrets, real account IDs or unscrubbed PII in fixtures or logs
- [ ] N/A (docs, CI or repo hygiene only)
