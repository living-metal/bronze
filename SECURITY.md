# Security policy

Bronze handles signed financial webhooks, signing secrets and delivery records. Treat security boundaries as required invariants on every change.

## Supported versions

Before `v1.0.0`, security fixes land on `main` and ship in the next release. Once `v1.0.0` is published, security patches will be supported on the latest `v1.x` release line.

## Reporting a vulnerability

**Do not report security vulnerabilities in public GitHub Issues.**

Report vulnerabilities privately through **GitHub Private Vulnerability Reporting** (**Security** tab -> **Report a vulnerability**) or by contacting the maintainer directly.

Include:

- A description of the vulnerability and affected component.
- Steps to reproduce or a minimal proof of concept.
- Expected security impact (for example, signature bypass, cross-tenant RLS leak, SSRF or secret disclosure).

Expect an initial acknowledgement within **48 hours** and a remediation plan once reproduced.

## Core security invariants in scope

- **Cryptographic verification:** Constant-time signature checks (`crypto/subtle.ConstantTimeCompare`) and replay-window enforcement on inbound webhooks.
- **Tenant and environment isolation:** PostgreSQL `FORCE ROW LEVEL SECURITY` with separate `bronze_migrator` and `bronze_app` (`NOSUPERUSER`, `NOBYPASSRLS`) roles.
- **Deny by default:** Every `/v1/` path needs an API key, except `POST /v1/ingest/{source_id}`, which the provider's signature authenticates. A path without a scope rule needs `admin`.
- **Payload scope:** `admin` does not include `payload`. Only a key with both scopes can create a raw route, switch a route to raw or change where a raw route sends. `payload` guards full bodies, not single fields: an `admin` key can still choose which fields a `custom_hmac` mapping copies into events. A key can grant only scopes it holds.
- **Secret protection:** Envelope encryption (AES-256-GCM) for stored signing secrets and salted hashes for API credentials.
- **One-time secrets:** An API key or route signing secret appears only in the response that creates or rotates it. The `bronze` commands save a new key to a new file with mode 0600 and never print it. No response contains a source's signing secret.
- **Outbound SSRF defense:** Socket-level IP validation inside `net.Dialer.Control` blocking loopback, RFC 1918, unspecified (`0.0.0.0`/`::`), IPv4-mapped IPv6, link-local, multicast, CGNAT (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`) and cloud-metadata ranges after DNS resolution, with `Proxy: nil`, response size caps via `io.LimitReader` and redirects disabled.
- **Payload and log hygiene:** Sensitive fields redacted in structured logs and inspection output, with 100% synthetic test fixtures.
- **Supply-chain security:** GitHub Actions pinned by full commit SHA, SHA-256 checksum verification for downloaded CI binaries, automated `govulncheck` and `CodeQL` scans, and SLSA build provenance attestations on tagged releases.
