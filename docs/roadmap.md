# Qala: Phase 0 plan and roadmap

Status: 2026-11-30. `[x]` done, `[~]` partly done / done differently from the plan, `[ ]` not done.

## Context

The design is complete ([design.md](design.md)). This plan only sets up the **structure**: empty crates that compile, the right dependency direction, version pins, a build/test environment in Docker, and CI. The real code comes in later steps (see "Next steps" below).

Decisions: build **in Docker** (no Rust/MSVC on the machine), **Phase 0 crates only**, root **`C:\0ismat\Project\Advanced_Db\qala`**.

## Layout

```
qala/
├── Cargo.toml              # [workspace] resolver 3, edition 2024, [workspace.dependencies], lints
├── rust-toolchain.toml     # 1.100.0 + clippy, rustfmt
├── deny.toml               # license allow list; bans wasmtime <48.0.7 and rmcp <2.1.0; bans aws-lc-rs
├── .gitignore  .gitattributes (eol=lf)  rustfmt.toml  README.md  LICENSE (Apache-2.0)
├── crates/
│   ├── qala-types/         # dependencies: none
│   ├── qala-query/         # → types          (pure parser; a fuzz/ directory is still to come)
│   ├── qala-db/            # → types, query   (sqlx)
│   ├── qala-settings/      # no qala dependencies (pure, typed settings)
│   ├── qala-tenant/        # → types, db
│   ├── qala-jobs/          # → types, db
│   ├── qala-doctor/        # → settings (sqlx for the role check)
│   ├── qala-server/        # → all of the above (axum 0.8)
│   └── qala-cli/           # → server (clap); binary name `qala`
├── migrations/meta/  migrations/tenant/
├── tests/                  # PG 19 integration tests (qala-it)
├── deploy/                 # dev.Dockerfile, compose.yaml
├── scripts/cargo.ps1       # docker run wrapper
├── .github/workflows/ci.yml
└── docs/design.md
```

## Steps

- [x] **1. Folder + git:** `qala/`, `git init -b main`, `.gitignore`, `.gitattributes`.
- [x] **2. Docker development environment:** `deploy/dev.Dockerfile` (rust:1-bookworm, cargo-deny 0.22.2, musl target), `scripts/cargo.ps1`, `rust-toolchain.toml` = 1.100.0.
  - Extra: a `cargo lint` alias in `.cargo/config.toml`, because PowerShell swallows `--`.
- [~] **3. Workspace `Cargo.toml`:** edition 2024, resolver 3, lints (`unsafe_code = "forbid"`, clippy `all`).
  - sqlx 0.9.1 (`runtime-tokio, tls-rustls-ring-webpki, postgres, migrate, macros, json, uuid`); `rust-version` 1.94 because of sqlx 0.9.
  - Difference from the plan: cargo warns about unused dependencies, so only the ones in use were added. `tower-http 0.6`, `garde 0.23`, `figment`, `jsonwebtoken 10` and uuid `v7` are noted as version reminders in a comment in `Cargo.toml`; `zeroize` was not added directly (it comes through secrecy).
- [x] **4. Crates:** nine crates, allowed internal dependencies, module skeletons. `qala-server`: `/health`, `/ready`. `qala-cli`: `serve` works; `migrate`, `project` and `doctor` return a "not written yet" error.
- [x] **5. Test infrastructure:** the `tests/` crate, skipped when `DATABASE_URL` is missing; a PG 19 version test; `compose.yaml` exposes PG 19 on `127.0.0.1:55432`.
- [x] **6. Quality gates:** `deny.toml`, `ci.yml` (fmt, clippy `-D warnings`, tests with a PG 19 service, cargo-deny, an aws-lc-rs tree check).
- [x] **7. Docs:** a copy of `docs/design.md`, `README.md`.
- [x] **8. First commit:** `0e6d7b2` "Phase 0 project skeleton".

## Verification

- [x] `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -D warnings` (`cargo lint`)
- [x] `cargo deny check` passes; `cargo tree -i aws-lc-rs` finds nothing in the tree
- [x] Dependency direction: no `sqlx` / `qala-db` in the `qala-query` tree; `qala-types` depends on no other qala crate
- [x] `cargo test --workspace` passes with PG 19 (45 tests at last count)
- [x] `qala serve` + `/health` and `/ready` → 200 (with curl inside the container)
- [x] The test container is shut down (`docker compose down -v`); the cache volumes remain
- [x] GitHub Actions actually running (2026-12-13: the `check`, `coverage`, `docker`, `musl` and `sdk-js` jobs run on every push and PR)
- [x] A static musl release binary (2026-12-13: CI job `musl`, artifact `qala-x86_64-linux-musl` + SHA-256)

## Completed after the plan

- [x] **qala-types** (`cf3d375`): `ProjectId` and UUID ids, `Ident`, `RoleName` / `ProjectRoles` / `AdminRoles`, `TokenHash`, `VerifiedClaims`, `ApiError` + SQLSTATE mapping. Restricted constructors are checked by a source scan.
- [x] **qala-db core** (`cf3d375`): `Budget`, `Ctx<Anon|Authed|Service>`, `TenantPool` (per-transaction role/claims/timeout, connection hygiene), `ScopedTx`.
- [x] **Meta DB and pool registry** (`a8987a3`): `migrations/meta/0001_projects.sql`, envelope encryption (ring AES-256-GCM), `MetaDb`, `PoolRegistry` (lazy opening, `evict`, `evict_idle`).
- [x] **qala-tenant provisioning** (`8e4cda0`): `Provisioner::provision` / `deprovision`, SCRAM verifier, tests with a non-superuser management role.
  - Deviations: `p_<id>_sql` is `NOLOGIN` for now; state goes `provisioning` → `active` (no warming).
- [x] **Audit fixes** (2026-12-08, [audit-report.md](audit-report.md)): `auth.uid()` returns NULL on an empty claim (anon/service);
  provisioning checks the final state transition; a cap on open pools (`RegistryConfig::max_pools`); meta APIs used
  only by tests moved to test support; empty skeleton crates (`qala-query`, `-settings`, `-jobs`, `-doctor`) and
  empty modules removed, to be added back when their code is written; the duplicate design document at the root deleted.

- [x] **Phase 1, smallest auth slice** (2026-12-09): the `qala-auth` crate, `migrations/meta/0002_auth.sql`
  (`api_keys`, `signing_keys`), in-project `auth.users` + `auth.create_user` / `auth.login_lookup`
  (`SECURITY DEFINER`, granted only to `anon`; through RLS the `user` role sees only its own row, without the password hash).
  Argon2id + semaphore, NFC + 15–128 characters; EdDSA JWT with ring (D3 deviation, design.md); the `qala_pk_` key;
  `qala keys create`, `qala serve` with real state; `evict_idle` every 60 s. End-to-end test: `tests/src/auth.rs`.
  - Known gap: the `auth` schema is set up by `provision`; it does not reach active projects provisioned earlier (tenant migration runner).

- [x] **Smallest Data API** (2026-12-09): `qala_db::schema_cache` (fail-closed: `public` + `ENABLE` + `FORCE` RLS,
  uncached catalog query), `qala_db::rest` (`GET` with `eq` filters, single-row `POST`; values through
  `json_populate_record`, columns as `Ident`), `Provisioner::run_user_sql` / `qala db push` (temporary `LOGIN` migrator
  + `SET ROLE owner`, `qala_meta` advisory lock), open CORS, `examples/notes`. Test: `tests/src/rest.rs` (two-user RLS,
  WITH CHECK, anon 403, unexposed table 404, `RESET ROLE` escape).

## Next steps

- [x] `qala project upgrade <id>`: reruns `init_database` on an active project (until versioned tenant migrations arrive)
- [x] `qala doctor`: environment variables, connections, meta migrations, management role privileges, CORS setting
- [x] Auth completion (2026-12-13): refresh grace window (30 s, `with_refresh_grace` at most 60 s; a replay within the window
  gets a new pair in the same session and the previous successor is deleted), `tv` cache with a 15 s TTL (a sign out on another
  replica takes effect within 15 s), password blocklist (`blocklist.rs`: repeats, sequences, keyboard walks, embedded common
  words, email / "qala"), JWKS (`GET /p/{id}/.well-known/jwks.json`), sessions (`GET auth/sessions`,
  `DELETE auth/sessions/{id}`; meta 0008 `family_id`). Test: `tests/src/auth.rs`. Remaining: a 100k-entry blocklist file
  and per-project additions (settings module)
- [x] Data API continued (2026-12-13): `neq / gt / gte / lt / lte / is.null / not.is.null` filters and keyset pagination
  (each filter in its own `json_populate_record` record; the expression is constant, so it matches indexes), the
  `qala.exposed_tables` allow list (old rule when empty), a request id layer (`x-request-id`, error body, log span,
  `application_name`). Remaining: schema cache (event trigger + counter; for now two catalog queries per request)
- [x] Production checks: a CORS list is required; `qala serve` will not start with a networked meta / management connection
  without `sslmode=verify-full` (loopback and Unix sockets are exempt); a warning if the master key is in an environment
  variable. `qala doctor` shows the same. HTTPS terminates at the proxy; SMTP checks come with email support
- [x] Password change (`PUT auth/user`, `tv` goes up) and IP-based rate limiting (password / token endpoints)
- [x] A task that calls `evict_idle` regularly (`qala serve`, 60 s)
- [x] Master key ring (2026-12-13): `MasterKeys` (highest version active, older ones only decrypt), `QALA_MASTER_KEY_FILE`
  (`<version> <base64>` lines) or `QALA_MASTER_KEY` + `QALA_MASTER_KEY_ID`; `qala master-key status / generate / rotate`
  (rewraps DEKs in batches, secrets unchanged); `qala doctor` catches versions that are not loaded.
  Test: `tests/src/master_key.rs`. Remaining: KMS / hardware keys (if needed)
- [x] `qala migrate` (`QALA_META_URL`), `qala project create <slug>`, `qala project provision <id>`
  (`QALA_ADMIN_URL`, `QALA_MASTER_KEY`); tried by hand on a local PG 19 with a non-superuser management role
- [x] Outbox worker (2026-12-13): `qala-jobs`, `pending_ops` (lease + `attempts` as proof of ownership, 2^n s backoff,
  dead letter), the project record and the provisioning job in one transaction; a reconciler led via
  `pg_try_advisory_lock` hands expired recycle bin entries over to deletion and requeues half-provisioned projects whose
  job was lost. Y2 recycle bin: `soft_deleted` (410), `qala project delete/restore/list`, `qala jobs list/retry/run`;
  running servers close the pools of inactive projects within 60 s. Test: `tests/src/jobs.rs`
- [x] Tenant migration runner (2026-12-13): `migrations/tenant/NNNN_*.sql` (role names as placeholders), versions in
  `qala.schema_migrations`, meta `schema_version`; each version in its own transaction with `SET LOCAL ROLE p_<id>_system`,
  `lock_timeout` 5 s + 3 retries, a `qala_meta` advisory lock; the project is `warming` meanwhile. The reconciler adds a
  `migrate` job for projects that fall behind; provisioning applies the latest version. First version: `qala.exposed_tables`.
  Test: `tests/src/jobs.rs`
- [x] API key lifecycle (2026-12-13, Y13 / Y14): the `sk` secret key (`service` role, BYPASSRLS; with a Bearer token the
  user role wins), new format `qala_<pk|sk>_v1_<project>_<base62 of 24 bytes>_<crc32>` (the old `qala_pk_<id>_…` still
  works), meta 0009 (`expires_at`, `last_used_at`), expiry also enforced in the cache, `keys rotate` (at most 24 hours of
  overlap), `keys list`, `keys revoke --id`, `last_used_at` collected in memory and written in bulk every 5 s,
  `qala secrets scan` (a CI step). Tenant migration 2: default DML privileges in `public` for the `service` role.
  Test: `tests/src/keys.rs`. Remaining: per-key scopes (specific tables only), management from a console
- [x] Usage and idempotency (2026-12-13, Y15 / Y16): meta 0010 `usage_daily` (day / metric counters gathered in memory,
  added every 5 s and also written on shutdown; `qala usage`), a per-project token bucket (`QALA_PROJECT_RPS`, `429` +
  `Retry-After`, plus a `rate_limited` counter), `Idempotency-Key` (meta `idempotency_keys`: project + user or key + key;
  fingerprint is the SHA-256 of method + path + query + body; a replay gets `Idempotent-Replay`, a different request 422,
  one still running 409, 60 s lease, swept after 24 hours, errors not stored). The Data API caller in one place
  (`Caller`). Test: `tests/src/usage.rs`. Remaining: a rate limit shared across replicas (per process for now),
  plans / quotas
- [x] MCP server, first slice (2026-12-13, Phase 4 / Y17): `POST /p/{id}/mcp` stateless Streamable HTTP (no session id,
  works behind two replicas without sticky sessions), version negotiation (2026-07-28, 2025-11-25, 2025-06-18),
  `list_tables` / `select_rows` (`readOnlyHint`, at most 100 rows, rows marked with a "data" warning),
  `qala://schema/<table>` resources; only tables this identity has privileges on are visible. A request with an `Origin`
  header gets 403 (DNS rebinding). Test: `tests/src/mcp.rs`. Remaining: RFC 9728 metadata and OAuth, prompt templates
- [x] TypeScript SDK, first slice (2026-12-13, Phase 4): `sdk/js` with no dependencies, no build step thanks to type
  stripping in Node 22.18+; auth (sign in / sign up / sign out, a single refresh 30 s before expiry and on 401, one shared
  concurrent refresh), a Data API query builder (filters, ordering, pagination, `Idempotency-Key`, a guard against
  `delete` without filters), Storage, `QalaError`. CI: `node --test` + `tsc`. Realtime came with the realtime entry;
  the rest is in the SDK publish-readiness entry
- [x] TypeScript SDK, publish readiness (2026-12-13): `select()` with columns, related tables and aggregates,
  `storage.createSignedUrl`; realtime `events` filter, `onStatus`, exponential backoff with jitter and `Retry-After`,
  immediate reconnect when the server ends a stream, `lastEventId` / `status` / `closed` on the subscription, and
  `realtime.changes()` as an async iterator. Package: Apache-2.0 metadata, `dist/` build with declarations
  (`tsconfig.build.json`, `npm pack`), CHANGELOG; CI packs it and imports the packed build. Manual
  `sdk-js publish` workflow (dry run by default, `npm` environment, `NPM_TOKEN`, provenance); nothing has been
  published. Remaining: the first publish (owner of the `@qala` npm scope), MCP helpers, end-to-end tests against a
  real server
- [x] Realtime, first slice (2026-12-13, Phase 5 / Y21): tenant 0004 `qala.changes` (table, operation, primary key; once
  every 1000 entries, those older than the last 100 000 are deleted) and the `qala.capture_change()` trigger the owner
  attaches. `GET /p/{id}/v1/realtime/{table}` SSE: the row is read at broadcast time with the listener's role (RLS) and
  its current state is sent; delete events go only to `service`. Resume with `Last-Event-ID` / `?after=` (Y21). SDK:
  `qala.realtime.subscribe`. Test: `tests/src/realtime.rs`. Remaining: fan-out via NOTIFY (for now one query per
  listener per second), WebSocket, channels / broadcast / presence and channel authorization (Y25), the old row under
  RLS for delete events
- [x] Storage, first slice (2026-12-13, Phase 5): tenant 0003 `storage.buckets` / `storage.objects` (owned by the project
  owner, FORCE RLS; the built-in rule only allows reading public buckets), `PUT / GET / DELETE
  /p/{id}/v1/storage/{bucket}/{name}` and listing. Files on local disk (`QALA_STORAGE_DIR`); the name is not written to
  disk (the object id is); uploads stream to a temporary file (limit + sha256), the record is inserted with the caller's
  role, the file is moved, commit. Downloads get `nosniff`, a `sandbox` CSP, and script types are sent as `attachment`.
  `qala storage bucket`. Test: `tests/src/storage.rs`. Remaining: orphan file cleanup (after crashes, files of
  projects purged from the recycle bin), multipart upload for large files, image transforms
- [x] S3-compatible Storage and signed links (2026-12-13, Phase 5): new crate `qala-storage` (SigV4 signing checked
  against the AWS example, a small hyper + rustls S3 client: put / get / delete / copy / list, path or virtual-hosted
  style) and `Blobs` (disk or S3). `QALA_S3_*` settings; uploads are staged in `QALA_STORAGE_TMP`, stored, then
  recorded (the file is removed if the insert fails). Signed links: `POST /p/{id}/v1/storage-url/{bucket}/{name}`
  for callers who can read the object, `GET` with `t` / `kid` / `sig` serves the file without a key; HMAC key derived
  per project from the master key (`MasterKey::mac_key`). Branches copy `storage.objects` and the files
  (`Provisioner::branch_objects`, not for anonymized copies); backups and restores read and write through `Blobs`;
  `project delete --now` and drills remove the project's files. CI job `s3` runs the client against a real S3-compatible server (RustFS). Tests:
  `qala-storage` unit tests, `tests/src/storage.rs` (links), `tests/src/branch.rs` (files)
- [x] Data API `select=` (2026-12-13): columns and aliases (`id,t:title`), `*`, related tables through foreign keys
  (`author:authors(name)` embeds an object when this row points at it, `comments(body)` an array of at most 1000 rows
  when rows there point at this row; a self-reference embeds the parent; `relation!constraint(...)` picks one of several
  keys), nested up to 3 levels and 8 embeddings, each table under its own RLS and only when it is exposed.
  Aggregates `count()`, `column.sum()` / `avg()` / `min()` / `max()`: plain columns become the groups; off unless the
  table's comment contains `qala:aggregates`. Response keys are bound as one text-array parameter, never SQL text.
  Also in MCP `select_rows`. Test: `tests/src/select.rs`. Remaining: filters and ordering inside an embedding,
  `HAVING`, embedding in write responses
- [x] Backup archives (2026-12-13): new crate `qala-archive` (tar + gzip with a pure Rust deflate, and the age v1
  format with X25519 recipients on ring + `x25519-dalek`: bech32 keys, HKDF, header HMAC, 64 KiB ChaCha20-Poly1305
  STREAM chunks; checked against the `age` tool in CI both ways). `Provisioner::backup_archive` packs a backup into
  `backups/<project>/<time>-<id>.tar.gz.age` in a target (`QALA_BACKUP_DIR` or `QALA_BACKUP_S3_*`, through `Blobs`),
  `archive::prune` keeps the newest N, `archive::fetch` downloads and unpacks one. CLI `qala backup keygen | run
  [--all] [--every 6h] [--keep N] | list`, and `restore` takes a directory, an archive file or a target key.
  Unencrypted archives only with `--unencrypted`. Tests: `qala-archive` unit tests, `tests/src/backup.rs`
- [x] Webhooks, first slice (2026-12-13, Phase 6 / Y29): meta 0011 `webhooks` (secret envelope encrypted, covered by
  master key rotation) and the `webhook_deliveries` queue (`SKIP LOCKED` + lease, 8 attempts with 5 s → 3 h backoff, a
  circuit breaker after 20 consecutive failures, replay with the same id, kept for 14 days). `qala-webhooks`: Standard
  Webhooks signatures (tested against the spec's example), https only, no connection if the resolved or given address
  is not public, no redirects, 10 s. Events: `user.created`, `storage.object.created/deleted`, `webhook.test`.
  `qala webhooks ...`. Test: `tests/src/webhooks.rs`. Remaining: table change events (from the realtime log), an HTTP
  management API, per-project delivery quotas
- [x] Event queue (2026-12-13, Phase 6): tenant 0005 `qala.events`. Events are written by triggers in the same
  transaction as the work (`auth.users` INSERT, `storage.objects` INSERT / DELETE); if the work rolls back, there is no
  event. The owner writes its own events with `qala.emit('app.<name>', data)` (built-in names are rejected). The mover
  scans projects with webhooks right after commit and every 5 s: `events_take` → meta `webhook_deliveries` (the delivery
  id is derived from event + endpoint, so a repeated move does not create a double delivery) → `events_ack`. Events that
  are not moved are deleted after 7 days.
- [x] TOTP second factor (2026-12-13, Phase 6): meta 0012 `mfa_totp` (secret envelope encrypted, covered by master key
  rotation; `last_step` stops the same code from passing twice), `mfa_recovery_codes` (10 codes, digest only, single
  use), `mfa_challenges` (sign-in with a correct password: 5 min, 5 attempts, single use; fails if a sign out / password
  change happened in between). RFC 6238 (HMAC-SHA1, 6 digits, 30 s, ±1 step), 5 failures / 15 min per user. Endpoints
  `auth/mfa`, `auth/mfa/totp`, `auth/mfa/totp/confirm`, `token?grant_type=mfa`; SDK `signIn` → `isMfaChallenge` →
  `verifyMfa`. `qala auth mfa-reset`. Test: `tests/src/mfa.rs`. Remaining: `aal` / `amr` claims in the access token and
  step-up verification, WebAuthn / passkeys, an option to close other sessions when a factor is enabled.
- [x] Personal data rights (2026-12-13, Phase 7 / the deletion and export part of Y31): tenant 0006 `qala.user_columns`
  (a foreign key to `auth.users (id)` or a uuid column with a `qala:user` comment), `qala.user_data`, `export_user`,
  `forget_user`, `export_me`, `forget_me`, the `user.deleted` event; meta 0013 `privacy_requests` (export once a day,
  forget record). Deletion is a single transaction (chained tables over several passes; if any row cannot be deleted,
  everything rolls back), then sessions and TOTP are deleted from meta and files from disk. Endpoints `auth/user/export`,
  `auth/user/forget` (password + TOTP), `auth/admin/users/{id}[/export]` (sk). SDK `exportMyData`, `deleteAccount`.
  Test: `tests/src/privacy.rs`. Remaining: crypto-shredding with per-user encrypted columns (for copies in backups),
  asynchronous export + signed URL for large data, a per-column anonymization policy
- [x] Project branches and anonymization (2026-12-13, Phase 7 / Y32): tenant 0007 `qala.user_sql_log` (`db push` records
  in the same transaction), `Provisioner::branch_into` = replay the history in a new project + `copy_data` (source
  `REPEATABLE READ READ ONLY`, target in one transaction, binary `COPY` stream, foreign key order, counters advanced,
  event / realtime logs cleared). `--anonymize`: column comment `qala:mask=...` or name guessing; seeded md5 masks,
  `auth.users` email derived from the id, password hash invalidated. `qala project branch`. Test:
  `tests/src/branch.rs`. Remaining: expiry for branches, automatic extraction of schemas from
  before 0007
- [x] Public forms (2026-12-13, Phase 7 / the core of Y19): tenant 0008 `qala.forms`, `form_challenges`,
  `form_submissions`; `form_get`, `form_challenge`, `form_submit` (spends the challenge, verifies `sha256(salt||n)`,
  3 s / duplicate checks, a `form.submitted` event in the same transaction if not spam, 90 days retention). New crate
  `qala-forms`: definitions, validation (CRLF / control characters, email, length), honeypot, link count, a disposable
  email list, proof of work. Endpoints `forms/{form}/challenge`, `forms/{form}` (pk); definitions, inbox / spam box (sk).
  SDK `forms.prepare/submit`, `solveChallenge`. Test: `tests/src/forms.rs`. Deviation from the design: a single-use
  challenge row in the tenant instead of a signed HMAC token (a single-use nonce needs state anyway, and no key
  management is needed). Remaining: email notifications, file fields, CAPTCHA adapters, difficulty based on a risk
  score, submission without JS
- [x] MCP write tools (2026-12-13, Phase 7 / Y17 continued): `insert_rows` / `update_rows` / `delete_rows`
  (`destructiveHint`), enabled per project (meta 0014 `projects.mcp_writes`, `qala project mcp-writes`), off for
  anonymous callers. Two steps: the preview really tries the change in a rolled-back transaction and writes a
  single-use, 5 min confirmation token bound to a digest of tool + arguments + caller into tenant 0009
  `qala.mcp_pending`; the confirmed call spends the token, applies the change and writes to `qala.mcp_audit` in the same
  transaction. Open-transaction variants `rest::{insert,update,delete}_in`. Test: `tests/src/mcp.rs`. Deviation from the
  design: preview + confirmation token instead of elicitation (a stateless server cannot start a question to the
  client); enabled per project through the CLI instead of approval in a panel. Remaining: elicitation (for stateful
  clients), approval from the panel, DDL tools
- [x] Passkeys (2026-12-13, Phase 7): new crate `qala-webauthn` (a small dependency-free CBOR decoder, `clientDataJSON` /
  `authenticatorData` / COSE key parsing, ES256 / EdDSA / RS256 with ring, UV required, origin must be a subdomain of the
  RP ID, the counter cannot go backwards; a `soft-authenticator` feature for tests). Meta 0015
  `projects.webauthn_rp_id / webauthn_origins`, `passkeys`, `webauthn_challenges` (5 min, single use). Endpoints
  `auth/passkeys[...]`; sign-in with discoverable credentials and no email, skips TOTP (UV is two factors).
  `qala project passkeys`. Forgetting a user deletes their passkeys. Test: `tests/src/passkey.rs`. Remaining:
  attestation / AAGUID, conditional UI and an SDK helper, the `amr` claim, creating an account with a passkey
- [~] Admin panel (2026-12-13, Phase 7): `GET /p/{id}/admin`, an embedded single page (dependency-free JS, strict CSP,
  no framing, data written only as text), with the secret key in the tab session. Endpoints `admin/overview`,
  `admin/users`; tenant 0010 `qala.admin_users`, `admin_user_count`, `admin_tables` (`SECURITY DEFINER`, `service`
  only). Table / user / form operations use the existing endpoints. Test: `tests/src/admin.rs`. Deviation from the
  design: the project's secret key instead of a separate admin account; settings changes stay in the CLI. Remaining:
  admin accounts + roles, settings editing, SQL editor, storage browser, charts
- [~] Plugin system (2026-12-13, Phase 7): new crate `qala-plugins` (wasmtime 51, core modules + Cranelift only; WASI,
  component model and SIMD off). Manifest `qala-plugin.toml` (endpoint | hook, events, memory / fuel / time / log
  permissions, upper limits), ABI v1 (`qala_alloc`, `qala_handle`, optional `qala.log`), import checks, a compiled module
  cache keyed by digest, epoch-based timeouts. Meta 0016 `plugins`. `POST /v1/fn/{name}`; `before_insert` /
  `before_update` hooks before Data API `POST` / `PATCH` (change / reject with 422, fail closed). CLI `qala plugin`.
  Test: `tests/src/plugins.rs`. Deviation from the design: no `hooks` Cargo feature (wasmtime is always compiled); CLI
  instead of a panel. Remaining: `qala.query()`, `qala.fetch()`, signup / file / abuse hooks, hooks for MCP and form
  writes, plugins in branches / backups, a Rust hook SDK crate, process isolation
- [x] Virus scanning (2026-12-13, Phase 7): the `qala_server::scan::VirusScanner` interface; `Clamd` (`INSTREAM`, TCP,
  timeout) and `Eicar` for development. A Storage upload scans the temporary file before the record is inserted:
  malicious gives `422` + a `qala::audit` log entry, a scanner error gives `503` (fail closed). `QALA_CLAMAV`,
  `QALA_SCAN=eicar` (blocked in production). Test: unit (fake `clamd`), `tests/src/scan.rs`. Remaining: rescanning
  existing files after a signature update, form file fields (no such field yet)
- [x] Sign in with OAuth (2026-12-13, Phase 7): `qala-oauth` (GitHub, Google, OIDC; code + PKCE S256, SSRF-protected
  `Client::fetch`), meta 0018 `oauth_providers` (client secret envelope encrypted, included in rotation), `oauth_states`,
  `oauth_codes`; tenant 0011 `auth.identities` + `auth.oauth_login`. Endpoints `/auth/oauth`, `/oauth/{name}`,
  `/oauth/{name}/callback`, `grant_type=oauth_code`; `QALA_PUBLIC_URL`. CLI `qala auth oauth set|list|rm|enable|disable`.
  Test: `tests/src/oauth.rs` (a local fake OIDC provider). Deviation from the design: no automatic account linking (no
  email verification), userinfo instead of `id_token` / `nonce`. Remaining: linking while signed in, Apple, an SDK
  helper, DPoP, including identities in backups / branches, OIDC discovery
- [~] Running multiple servers (2026-12-13, Phase 7): meta 0017 `nodes`, `rate_counters` (`UNLOGGED`) and triggers that
  send `NOTIFY` on the `qala_cluster` channel (`api_keys` revocation / expiry / deletion, `signing_keys`, `projects`
  state / CORS); the `tv` event is sent by hand on sign out, password change and deletion. Every node listens, evicts the
  affected cache entries and empties everything on disconnect. Sign-in / second-factor counters are shared in meta
  (`with_shared_limits`, on in `serve`); the project rate limit is divided by the number of live nodes (heartbeat every
  10 s). CLI `qala nodes`. Test: `tests/src/cluster.rs`. Deviation from the design: a single-row update per attempt
  (sign-in / second factor only) instead of a quota-leasing `RateStore`; the Data API rate limit is divided by the node
  count. Remaining: per-node IP limits, realtime presence
- [x] Vector search (2026-12-13, Phase 7): `qala project vector <id>` installs pgvector into `public` (prints the psql
  line if not a superuser). `POST /rest/{table}/search` with `cosine` / `l2` / `inner_product`, k ≤ 100, Data API
  filters, `max_distance`; column type and dimension are checked against the catalog, RLS applies. Branches and restores
  install extensions first (manifest `extensions`); the source role names in copied `GRANT`s are now translated to the
  target's (an earlier bug). SDK `Table.search`. Test: `tests/src/vector.rs` (pgvector required in CI). Remaining:
  generating embeddings (deliberately out of scope), a helper for index management
- [~] Backup v2 (2026-12-13, Phase 7 / Y30): `qala-tenant::backup`: binary `COPY` from a single
  `REPEATABLE READ READ ONLY` snapshot (`auth.users`, Storage records + files, forms, `public` in FK order),
  `manifest.json` written last and atomically, table digests with `--verify`. Restore only into an empty new project:
  the schema history is replayed, data loads in one transaction, row counts + digests + table / column / file names are
  verified, counters advanced. CLI `qala backup create|restore|drill` (the drill measures RTO and deletes the temporary
  project). Test: `tests/src/backup.rs`. Deviation from the design: a native logical backup instead of `pg_dump` (the
  PG 16 client cannot dump PG 19). Encryption, compression, a target, a scheduler and retention came later (see
  the backup archives entry). Remaining: incremental backups and PITR (cluster level), automatic quarterly drills
- [x] User migrations (2026-12-13): tenant 0012 `qala.user_migrations` (version, name, SHA-256) written with
  `qala.record_user_migration` in the same transaction as each file; `Provisioner::migrate_user` (one transaction per
  file, stops at the first failure, refuses an edited applied file or an out-of-order version), branches and backups
  carry the records. Linter `qala_tenant::lint` (13 rules: transaction control, non-transactional statements, weakened
  RLS, `GRANT … TO PUBLIC`, `SECURITY DEFINER` without `search_path`, data loss, locks, renames, tables without RLS).
  The reconciler closes a migrator role left open by a dead CLI (`close_stale_migrators`, meta try-lock). CLI
  `qala db lint|migrate|status`, `push` lints too. Docs: docs/migrations.md. Test: `tests/src/user_migrations.rs`.
  Remaining: `qala db push --plan` (expand/contract), linting inside function bodies, console editors on this path
- [x] qala-server: `ApiError` responses, CORS (`Idempotency-Key` allowed; `x-request-id`, `Idempotent-Replay`, `Retry-After` exposed), a `RequestId` layer, a 30 s request timeout
- [~] Known gap: unknown project ids are not cached; a key with a broken format / CRC no longer reaches the database, but a well-formed fake key still costs one meta query
- [x] New crates with their first code (2026-12-13; `qala-jobs` came earlier):
  - `qala-query`: the Data API query string parser (`Select`, `Filter`, `Op`) moved out of `qala-db`; pure, no `sqlx`.
    `select=` grammar added later (see the Data API `select=` entry). Remaining: fuzz targets.
  - `qala-settings`: typed settings with defaults and bounds; `QALA_DB_BUDGET` and `QALA_POOL_CONNECTIONS` replace the
    fixed budget and pool size. Remaining: per-project settings with a versioned store, JSON Schema.
  - `qala-doctor`: admin role privileges, server version, TLS on network connections and the settings check, used by
    `qala doctor` and the production start checks. Remaining: cluster health, meta ↔ `pg_database` ↔ blob reconciliation.
  - Other crates in the design (`qala-egress`, `qala-policy` …) are still added only together with their code.
