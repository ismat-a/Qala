# HTTP API and CLI reference

## CLI quick reference

The environment variables and commands below are what a first local run needs. Production setup, roles and grants are in
[deploy.md](deploy.md).

```powershell
$env:QALA_META_URL   = "postgres://...@localhost:5432/qala_meta"   # meta database (created beforehand)
$env:QALA_ADMIN_URL  = "postgres://qala_mgmt:...@localhost:5432/postgres"  # management role: not superuser; CREATEROLE CREATEDB BYPASSRLS + pg_signal_backend
$env:QALA_MASTER_KEY = "<base64 of 32 bytes>"                         # losing it = losing project secrets; in production use QALA_MASTER_KEY_FILE
qala doctor                         # reports a missing environment variable, role privilege or migration
qala migrate
qala project create demo-app        # "project 1: provisioned"
qala project list                   # status, time left for projects in the recycle bin
qala jobs list                      # provisioning / deletion queue, dead-letter (`qala jobs retry <id>`)
qala db push 1 schema.sql          # tables + RLS policies, as p_1_owner (linted first)
qala db migrate 1 migrations/      # versioned files 0001_x.sql ... (docs/migrations.md)
qala db lint migrations/           # checks SQL without running it
qala db status 1 migrations/       # applied / changed / pending files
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

## HTTP endpoints

All project endpoints live under `/p/{id}/`. Feature documents ([features.md](features.md)) describe the endpoints of
each optional feature in more detail.

| Endpoint | Body / headers |
| --- | --- |
| `POST /p/{id}/v1/auth/signup` | `apikey`; `{"email", "password"}` (at least 15 characters or the stricter [project minimum](admin.md#password-policy); common / guessable passwords and the email itself are rejected) → `201 {access_token, refresh_token, session_id, expires_in, user}` |
| `POST /p/{id}/v1/auth/token?grant_type=password` | `apikey`; `{"email", "password"}` → `200 {access_token, ...}` |
| `POST /p/{id}/v1/auth/token?grant_type=refresh_token` | `apikey`; `{"refresh_token"}` → a new pair. If a used token comes back within 30 s (the response was lost), a new pair; if it comes later, all sessions are closed |
| `GET /p/{id}/v1/auth/sessions` | `apikey`, Bearer → open sessions `[{id, started_at, last_refreshed_at, expires_at}]` |
| `DELETE /p/{id}/v1/auth/sessions/{session}` | `apikey`, Bearer → `204`; that session can no longer be refreshed (its access token lives at most 15 min) |
| `GET /p/{id}/.well-known/jwks.json` | No auth; Ed25519 public key for verifying access tokens in external services |
| `GET /p/{id}/v1/auth/user` | `apikey`, `Authorization: Bearer <token>` → `{id, email}` |
| `POST /p/{id}/v1/auth/mfa/totp` | Bearer → 201 `{secret, uri}` (`otpauth://`, QR code); does not affect sign-in until confirmed |
| `POST /p/{id}/v1/auth/mfa/totp/confirm` | Bearer, `{code}` → `{recovery_codes}` (only in this response) |
| `GET /p/{id}/v1/auth/mfa` · `DELETE /p/{id}/v1/auth/mfa/totp` | Status `{totp, recovery_codes_left}` · disable with `{code}` (TOTP or recovery code) → 204 |
| `POST /p/{id}/v1/auth/passkeys/login/options` · `.../passkeys/login` | Passkey sign-in: options → `navigator.credentials.get()` → session. Registration `.../passkeys/register/options` · `.../passkeys/register` (Bearer); [passkey.md](passkey.md) |
| `POST /p/{id}/v1/auth/token?grant_type=mfa` | With TOTP enabled, password sign-in returns `{mfa_required, mfa_token, expires_in}`; `{mfa_token, code}` → session. Token valid 5 min, 5 attempts, single use |
| `PUT /p/{id}/v1/auth/user` | `apikey`, Bearer; `{"current_password", "password"}` → new session; other sessions are closed |
| `GET /p/{id}/v1/rest/{table}?column=eq.value&order=column.desc&limit=n` | `apikey`; with Bearer the `user` role, otherwise an `sk` key gets `service` (RLS bypassed) and a `pk` key gets `anon` → JSON array. Filters: `eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `is.null`, `not.is.null`. Pagination: keyset (`order=id&id=gt.<last id>`) or `offset`. `select=` shapes the rows: `id,t:title`, `*`, related tables through foreign keys (`author:authors(name)` → object, `comments(body)` → array, `authors!posts_author_id_fkey(name)` when two keys join the same tables), and, on tables whose comment contains `qala:aggregates`, `count()`, `col.sum()`, `col.avg()`, `col.min()`, `col.max()` grouped by the plain columns |
| `POST /p/{id}/v1/rest/{table}` | `apikey`, Bearer; JSON object → `201` inserted row. Optional `Idempotency-Key` |
| `POST /p/{id}/v1/rest/{table}/search` | `apikey`; `{column, vector, k?, metric?, filter?, max_distance?}` → nearest rows, with `_distance` ([vector.md](vector.md)) |
| `POST /p/{id}/v1/fn/{name}` | `apikey`, optional Bearer; JSON body → the plugin's response ([plugins.md](plugins.md)) |
| `GET /p/{id}/v1/realtime/{table}?after=n` | `apikey`, optional Bearer → `text/event-stream`; event `id`, `event: insert/update/delete`, `data: {"pk", "record"}`. `record` is the row's current state (no event if it is not visible); delete events go only to `sk` keys. Requires a single-column primary key; the stream closes after 5 min and the client reconnects |
| `PUT /p/{id}/v1/storage/{bucket}/{name}` | `apikey`, optional Bearer; the body is the file itself, `Content-Type` is stored → `201` record. Same name `409`, over the limit `413`, RLS rejection `403` |
| `GET /p/{id}/v1/storage/{bucket}/{name}` | The file; `nosniff`, `sandbox` CSP, HTML / SVG / JS served as `attachment`. An object that is not visible returns `404` |
| `DELETE /p/{id}/v1/storage/{bucket}/{name}` | `204`; the stored file is deleted too |
| `POST /p/{id}/v1/storage-url/{bucket}/{name}` | `apikey`, optional Bearer; body `{"expires_in": seconds}` (optional, default 3600, at most 604800) → `{"url", "expires_at"}`. Only a caller who can read the object gets a link (else `404`). `url` is relative to the server address |
| `GET /p/{id}/v1/storage-url/{bucket}/{name}?t=&kid=&sig=` | The file, **no key needed**, until `expires_at`. The link names one version of the object: after a delete or a new upload under the name it returns `404`; a wrong or expired signature returns `403`. Rotating the master key ends all links |
| `GET /p/{id}/v1/storage/{bucket}?prefix=&limit=&offset=` | Visible objects `[{id, name, owner, size, content_type, created_at}]`, by name |
| `POST /p/{id}/mcp` | `apikey`, optional Bearer; JSON-RPC 2.0 (MCP). Requests from a browser (`Origin`) get `403` |
| `GET /health` · `GET /ready` | No auth; liveness and readiness |
| `GET /metrics` | Only when `QALA_METRICS_TOKEN` is set; `Authorization: Bearer <token>` → Prometheus text ([deploy.md](deploy.md)) |

The API exposes only tables in the `public` schema with `ENABLE` + `FORCE ROW LEVEL SECURITY`; grants and policies decide access. If at least one table is written to `qala.exposed_tables`, only the listed tables are exposed. Request bodies are limited: 16 KiB on the sign-up, sign-in and account endpoints, 256 KiB on forms, 2 MiB elsewhere (Storage uploads have their own limit); a larger body gets `413` with the usual error body. Every response carries an `x-request-id` header; the `request_id` in error bodies and the log line have the same value.
