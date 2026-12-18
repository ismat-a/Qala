# Changelog

All notable changes to Qala are listed here. Versions follow [Semantic Versioning](https://semver.org/); while the
version starts with `0.`, any release may change the API, the CLI or the database layout. The TypeScript SDK has its own
changelog in [sdk/js/CHANGELOG.md](sdk/js/CHANGELOG.md).

## 0.2.0 (unreleased)

- Optional email verification and MFA-aware password recovery via a loopback SMTP relay.
  A new account page supports sign-up, login, verification and recovery.
- Per-project password registration and minimum length rules with versioned updates.
  Operators can delegate editing to project secret keys.
- Turkish admin console with storage browsing, usage charts, table visibility checks,
  visual form editing, duplicate creation protection and inbox moderation.
- Upgrade with `qala migrate` and apply the application role grants in [deployment](docs/deploy.md).
  The email action grant is required for account deletion. Policy editing is optional.

## 0.1.0-alpha (2026-12-13)

First public pre-release. Qala is usable for trying out and for small projects; it has not had a security audit by an
outside party, and upgrades between alpha versions may need manual steps.

### Server

- **Projects:** one server hosts many projects, each in its own PostgreSQL database with its own roles. Provisioning,
  deletion and schema upgrades run from an outbox with retries and a dead-letter queue; deleted projects stay in a
  recycle bin for 7 days.
- **Auth:** email + password with refresh-token sessions, TOTP second factor with recovery codes, passkeys (WebAuthn),
  OAuth sign-in with GitHub, Google or any OIDC provider, session list and revoke, JWKS, login limits per email and
  address.
- **Data API:** REST reads and writes under row-level security, with filters, ordering, keyset and offset paging,
  `select=` with columns, related tables and aggregates, `Idempotency-Key` for safe retries, vector search with pgvector.
- **Realtime:** table changes as Server-Sent Events under RLS, resumable with `Last-Event-ID`.
- **Storage:** buckets on local disk or S3-compatible storage, signed download URLs, optional ClamAV scanning.
- **Extend:** webhooks with signatures and retries, WASM plugins (endpoints and write hooks), public forms with a
  proof-of-work challenge, an MCP server for AI agents with confirmed writes.
- **Operate:** API keys with rotation and expiry, a master key ring with rotation, usage counters and per-project rate
  limits, encrypted and compressed backups (local or S3) with a scheduler and retention, project copies (branches),
  personal data export and deletion, several nodes behind a load balancer, metrics, an admin panel and `qala doctor`.
- **User migrations:** versioned SQL files applied with `qala db migrate`, a linter for risky statements
  (`qala db lint`), and cleanup after a crashed migration.

### Distribution

- A static Linux binary (`qala-x86_64-linux-musl`, no glibc needed) with its SHA-256 checksum is attached to the
  GitHub release.
- A container image can be built from `deploy/Dockerfile`; see [docs/deploy.md](docs/deploy.md).

### Not yet included

- The TypeScript SDK (`@qala/client` 0.1.0) is ready to publish but is not on npm yet.
- Multipart uploads, filters and ordering inside embedded tables, and Sign in with Apple are still open; see
  [docs/roadmap.md](docs/roadmap.md) for the full list.
