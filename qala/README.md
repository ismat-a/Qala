# Qala

Open-source PostgreSQL backend platform (Rust). Design: [docs/design.md](docs/design.md) (the documents under `docs/` are in Turkish).

Status: first usable slice.
- **Auth:** email + password sign-up / sign-in (EdDSA access token), rotating refresh token (30 days), sign-out (`/auth/logout`; access tokens issued before sign-out are invalidated immediately too), per-email login limit (5 failures / 15 min). Optional TOTP second factor (authenticator app, 10 one-time recovery codes); a lost factor is removed with `qala auth mfa-reset <id> <user>`. Email-less sign-in with passkeys (WebAuthn), enabled per project with `qala project passkeys`; details: [docs/passkey.md](docs/passkey.md).
- **Data API:** read, insert, update (`PATCH`) and delete (`DELETE`) on a single table under RLS. Reads take `order=column.desc,other`, `limit` (at most 1000) and `offset`; update and delete accept only `column=eq.value` filters and require at least one. Tables and policies via `qala db push`.
- **Project lifecycle:** provisioning and deletion run from an outbox (`pending_ops`): `qala serve` runs the worker (when `QALA_ADMIN_URL` is set), failed jobs are retried with backoff, and jobs that run out of attempts go to a dead-letter queue. `qala project delete <id>` moves a project to the recycle bin (7 days, API returns 410), `qala project restore <id>` brings it back, `--now` deletes immediately.
- **Upgrades:** versioned tenant migrations (`migrations/tenant`) are applied in the background by the server's worker to projects that are behind (meanwhile the project is briefly `warming`, 503); `qala project upgrade <id>` runs them by hand.
- **API keys:** `pk` (publishable, lives in the client; `anon` / `user` role) and `sk` (secret, server only; `service` role, bypasses RLS). Format `qala_<pk|sk>_v1_<project>_<random>_<crc32>`: leak scanners recognise it, and a malformed key is rejected before it reaches the database. Optional expiry, overlapping rotation, `last_used_at` (written in batches every few seconds), `qala secrets scan` (also runs in CI).
- **Safe retries for writes:** if a `POST` / `PATCH` / `DELETE` request carries an `Idempotency-Key` header, the same request is processed only once within 24 hours; a repeat returns the earlier response with `Idempotent-Replay: true`, a different request with the same key gets `422`, and `409` while the first one is still running. Error responses are not stored.
- **Usage and rate limits:** daily counters per project (`qala usage <id>`), and a per-project requests-per-second limit on the Data API (`QALA_PROJECT_RPS`, default 200; excess requests get `429` + `Retry-After`).
- **Vector search:** nearest-neighbour search on `vector(n)` columns with pgvector (`POST /rest/{table}/search`), with Data API filters and RLS; enabled with `qala project vector <id>`. Details: [docs/vector.md](docs/vector.md).
- **Plugins (WASM):** WebAssembly modules uploaded per project: `POST /v1/fn/{name}` endpoints, and hooks that change or reject a row before a Data API write; run in a sandbox limited by fuel, memory and time, without WASI. `qala plugin add|list|rm|enable|disable`. Details: [docs/plugins.md](docs/plugins.md).
- **OAuth sign-in:** GitHub, Google or your own OIDC provider (Keycloak, Authentik …); authorization code + PKCE, session via a one-time `qala_code`; unverified emails and automatic linking to existing accounts are rejected. `qala auth oauth set|list|rm|enable|disable`. Details: [docs/oauth.md](docs/oauth.md).
- **Multi-node:** several `qala serve` processes connected to the same meta database run behind a load balancer; key revocation, sign-out and project changes reach every node's cache through `LISTEN` / `NOTIFY`, the login attempt limit is shared, and `qala nodes` lists the running nodes. Details: [docs/cluster.md](docs/cluster.md).
- **Admin panel:** `https://<server>/p/{id}/admin`, opened with the project's secret key: overview, tables and their rows, user search / export / deletion, form inboxes. Details: [docs/admin.md](docs/admin.md).
- **MCP server:** `POST /p/{id}/mcp` (stateless Streamable HTTP; 2026-07-28, 2025-11-25, 2025-06-18). AI agents read the project with the `list_tables` and `select_rows` tools and the `qala://schema/<table>` resources; authorisation is the same as the Data API (key + optional Bearer, RLS). Write tools (`insert_rows`, `update_rows`, `delete_rows`) are enabled per project with `qala project mcp-writes <id> on`; every write first returns a preview and a one-time confirmation id, and confirmed writes go into the audit log. Details: [docs/mcp.md](docs/mcp.md).
- **TypeScript SDK:** `sdk/js` (`@qala/client`, no dependencies): auth (refreshes tokens on its own), Data API query builder, Storage. See [sdk/js/README.md](sdk/js/README.md).
- **Realtime:** `GET /p/{id}/v1/realtime/{table}` (Server-Sent Events). A `qala.capture_change()` trigger is attached to the table; events are read with the listener's role, under RLS. A disconnected client resumes where it left off with `Last-Event-ID`.
- **Storage:** upload / download / list / delete files in buckets (`/p/{id}/v1/storage/...`), on local disk (`QALA_STORAGE_DIR`). Access is controlled by RLS policies on `storage.objects`; a `--public` bucket is readable by everyone. Create a bucket: `qala storage bucket <id> <name> [--public] [--max-bytes N]`. Optional virus scanning (ClamAV, `QALA_CLAMAV`): [docs/scan.md](docs/scan.md).
- **Webhooks:** `user.created`, `user.deleted`, `storage.object.created`, `storage.object.deleted`, and `app.*` events that the owner writes from SQL with `SELECT qala.emit('app.order.paid', '{...}')`, are written to the project database in the same transaction as the work (if the work is rolled back, so is the event), then sent, signed (`webhook-id`, `webhook-timestamp`, `webhook-signature`), to the project's endpoints in [Standard Webhooks](https://www.standardwebhooks.com/) format. At-least-once delivery, up to 8 attempts with increasing backoff; an endpoint is suspended after 20 consecutive failures. https and public internet addresses only (SSRF protection). `qala webhooks create <id> <url> [--events ...]`, `list`, `deliveries`, `replay`, `test`, `enable`, `delete`.
- **Personal data (KVKK / GDPR):** users can download their own data as JSON (`POST /auth/user/export`, once a day) and delete their account (`POST /auth/user/forget`, requires the password and TOTP if enabled). With the secret key, the server can do the same for a given user (`GET /auth/admin/users/{id}/export`, `DELETE /auth/admin/users/{id}`). A user's data is the rows in columns that have a foreign key to `auth.users (id)` or the comment `qala:user`, plus the Storage files they own. Deletion is all-or-nothing. Details: [docs/privacy.md](docs/privacy.md).
- **Project copies:** `qala project branch <id> <slug> [--anonymize]` copies the schema (`db push` history), the users and the `public` tables into a new project; `--anonymize` masks columns such as email, name, phone, address and IP in a seeded, consistent way. Details: [docs/branch.md](docs/branch.md).
- **Public forms:** write endpoints that need no session, such as a contact form; defined with the secret key, submitted with the publishable key. One-time challenge + SHA-256 proof of work (ALTCHA format), honeypot, rate and content checks; suspicious submissions are not deleted but go to a spam box. Notification via the `form.submitted` webhook. SDK `qala.forms.submit(...)`. Details: [docs/forms.md](docs/forms.md).
- **Backup and restore:** `qala backup create|restore|drill` backs up a project from a single snapshot (schema, users, Storage files, forms, `public` tables) and restores it into a new project in one transaction with checksum verification; `drill` measures how long a restore takes. Details: [docs/backup.md](docs/backup.md).
- **Limits and settings:** 30 requests per minute per IP per project on the password / token endpoints; a per-project CORS list with `qala project cors <id> <origins>`.
- **Not yet:** keyset pagination (`offset` for now), TLS (use a reverse proxy: [docs/deploy.md](docs/deploy.md)).

Running without Docker: [docs/deploy.md](docs/deploy.md). Example site: [examples/notes](examples/notes/README.md). Plan: [docs/plan-faz0.md](docs/plan-faz0.md).

```powershell
$env:QALA_META_URL   = "postgres://...@localhost:5432/qala_meta"   # meta database (created beforehand)
$env:QALA_ADMIN_URL  = "postgres://qala_mgmt:...@localhost:5432/postgres"  # management role: not superuser; CREATEROLE CREATEDB BYPASSRLS + pg_signal_backend
$env:QALA_MASTER_KEY = "<base64 of 32 bytes>"                         # losing it = losing project secrets; in production use QALA_MASTER_KEY_FILE
qala doctor                         # reports a missing environment variable, role privilege or migration
qala migrate
qala project create demo-app        # "project 1: provisioned"
qala project list                   # status, time left for projects in the recycle bin
qala jobs list                      # provisioning / deletion queue, dead-letter (`qala jobs retry <id>`)
qala db push 1 schema.sql          # tables + RLS policies, as p_1_owner
qala keys create 1                 # qala_pk_v1_1_... (shown once)
qala keys create 1 --secret --expires-days 90   # qala_sk_v1_1_...: server only
qala keys list 1                   # kind, status, last use, expiry (values are not shown)
qala keys rotate qala_sk_v1_1_... --overlap-hours 2   # new key; the old one stays valid for 2 more hours
qala keys revoke qala_pk_v1_1_...  # or --id <id>; a running server rejects it within 60 s
qala secrets scan .                # searches files for keys; exit code 1 if an sk is found
qala usage 1                       # request counts for the last 30 days
qala serve                         # 127.0.0.1:8080
qala master-key status             # how many secrets each master key version wraps (rotation: docs/deploy.md)
```

| Endpoint | Body / headers |
| --- | --- |
| `POST /p/{id}/v1/auth/signup` | `apikey`; `{"email", "password"}` (at least 15 characters; common / guessable passwords and the email itself are rejected) → `201 {access_token, refresh_token, session_id, expires_in, user}` |
| `POST /p/{id}/v1/auth/token?grant_type=password` | `apikey`; `{"email", "password"}` → `200 {access_token, ...}` |
| `POST /p/{id}/v1/auth/token?grant_type=refresh_token` | `apikey`; `{"refresh_token"}` → a new pair. If a used token comes back within 30 s (the response was lost), a new pair; if it comes later, all sessions are closed |
| `GET /p/{id}/v1/auth/sessions` | `apikey`, Bearer → open sessions `[{id, started_at, last_refreshed_at, expires_at}]` |
| `DELETE /p/{id}/v1/auth/sessions/{session}` | `apikey`, Bearer → `204`; that session can no longer be refreshed (its access token lives at most 15 min) |
| `GET /p/{id}/.well-known/jwks.json` | No auth; Ed25519 public key for verifying access tokens in external services |
| `GET /p/{id}/v1/auth/user` | `apikey`, `Authorization: Bearer <token>` → `{id, email}` |
| `POST /p/{id}/v1/auth/mfa/totp` | Bearer → 201 `{secret, uri}` (`otpauth://`, QR code); does not affect sign-in until confirmed |
| `POST /p/{id}/v1/auth/mfa/totp/confirm` | Bearer, `{code}` → `{recovery_codes}` (only in this response) |
| `GET /p/{id}/v1/auth/mfa` · `DELETE /p/{id}/v1/auth/mfa/totp` | Status `{totp, recovery_codes_left}` · disable with `{code}` (TOTP or recovery code) → 204 |
| `POST /p/{id}/v1/auth/passkeys/login/options` · `.../passkeys/login` | Passkey sign-in: options → `navigator.credentials.get()` → session. Registration `.../passkeys/register/options` · `.../passkeys/register` (Bearer); [docs/passkey.md](docs/passkey.md) |
| `POST /p/{id}/v1/auth/token?grant_type=mfa` | With TOTP enabled, password sign-in returns `{mfa_required, mfa_token, expires_in}`; `{mfa_token, code}` → session. Token valid 5 min, 5 attempts, single use |
| `PUT /p/{id}/v1/auth/user` | `apikey`, Bearer; `{"current_password", "password"}` → new session; other sessions are closed |
| `GET /p/{id}/v1/rest/{table}?column=eq.value&order=column.desc&limit=n` | `apikey`; with Bearer the `user` role, otherwise an `sk` key gets `service` (RLS bypassed) and a `pk` key gets `anon` → JSON array. Filters: `eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `is.null`, `not.is.null`. Pagination: keyset (`order=id&id=gt.<last id>`) or `offset` |
| `POST /p/{id}/v1/rest/{table}` | `apikey`, Bearer; JSON object → `201` inserted row. Optional `Idempotency-Key` |
| `POST /p/{id}/v1/rest/{table}/search` | `apikey`; `{column, vector, k?, metric?, filter?, max_distance?}` → nearest rows, with `_distance` ([docs/vector.md](docs/vector.md)) |
| `POST /p/{id}/v1/fn/{name}` | `apikey`, optional Bearer; JSON body → the plugin's response ([docs/plugins.md](docs/plugins.md)) |
| `GET /p/{id}/v1/realtime/{table}?after=n` | `apikey`, optional Bearer → `text/event-stream`; event `id`, `event: insert/update/delete`, `data: {"pk", "record"}`. `record` is the row's current state (no event if it is not visible); delete events go only to `sk` keys. Requires a single-column primary key; the stream closes after 5 min and the client reconnects |
| `PUT /p/{id}/v1/storage/{bucket}/{name}` | `apikey`, optional Bearer; the body is the file itself, `Content-Type` is stored → `201` record. Same name `409`, over the limit `413`, RLS rejection `403` |
| `GET /p/{id}/v1/storage/{bucket}/{name}` | The file; `nosniff`, `sandbox` CSP, HTML / SVG / JS served as `attachment`. An object that is not visible returns `404` |
| `DELETE /p/{id}/v1/storage/{bucket}/{name}` | `204`; the file is deleted from disk too |
| `GET /p/{id}/v1/storage/{bucket}?prefix=&limit=&offset=` | Visible objects `[{id, name, owner, size, content_type, created_at}]`, by name |
| `POST /p/{id}/mcp` | `apikey`, optional Bearer; JSON-RPC 2.0 (MCP). Requests from a browser (`Origin`) get `403` |

The API exposes only tables in the `public` schema with `ENABLE` + `FORCE ROW LEVEL SECURITY`; grants and policies decide access. If at least one table is written to `qala.exposed_tables`, only the listed tables are exposed. Every response carries an `x-request-id` header; the `request_id` in error bodies and the log line have the same value.

## Layout

| Path | Purpose |
| --- | --- |
| `crates/qala-types` | Newtypes, `Ident`, `RoleName`, `VerifiedClaims`, `ApiError`; no IO |
| `crates/qala-db` | Meta DB, envelope encryption, `TenantPool`, budget, `ScopedTx`, `PoolRegistry`, exposed tables, REST queries |
| `crates/qala-tenant` | Role and database provisioning / deletion; the in-project `auth` schema |
| `crates/qala-jobs` | Outbox worker (`SKIP LOCKED`, leases, dead-letter) and single-leader reconciler |
| `crates/qala-auth` | Argon2id passwords, EdDSA JWT (ring), `pk` / `sk` API keys and scanner, sign-up / sign-in |
| `crates/qala-webhooks` | Webhook signatures, SSRF-protected https client, delivery worker |
| `crates/qala-server` | axum router: `/health`, `/ready`, auth endpoints |
| `crates/qala-cli` | The `qala` binary |
| `tests/` (`qala-it`) | PostgreSQL 19 integration tests |
| `migrations/meta`, `migrations/tenant` | Meta and tenant SQL migrations |
| `deploy/`, `scripts/` | Docker development environment, `cargo.ps1` |
| `docs/` | Design (`design.md`, the single source of truth) and phase plan |
| `examples/` | Example sites (`notes`: a single HTML file) |

Dependency direction: `qala-types` ← `qala-db` ← modules ← `qala-server` ← `qala-cli`.
The other crates in the design (`qala-query`, `qala-settings`, `qala-doctor` …)
are added together with their first code; no empty skeletons are kept.

## Building with Docker (without installing Rust on Windows)

```powershell
docker build -t qala-dev -f deploy/dev.Dockerfile deploy
./scripts/cargo.ps1 check --workspace
./scripts/cargo.ps1 lint          # clippy -D warnings (.cargo/config.toml)
./scripts/cargo.ps1 deny check
```

Database tests:

```powershell
docker compose -f deploy/compose.yaml up -d --wait db
$env:DATABASE_URL = "postgres://postgres:qala@host.docker.internal:55432/postgres"
./scripts/cargo.ps1 test --workspace
docker compose -f deploy/compose.yaml down -v
```

Cache volumes: `qala-cargo-registry`, `qala-cargo-git`, `qala-target`.
