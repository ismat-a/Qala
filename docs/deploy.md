# Running without Docker

Qala is a single binary; it needs only a PostgreSQL (19+) cluster next to it. The binary does not do TLS: a
reverse proxy in front (Caddy / nginx) terminates HTTPS, and Qala listens only on `127.0.0.1`.

## 1. PostgreSQL

The meta database, the management role and the HTTP server's role (once, as superuser):

```sql
CREATE ROLE qala_mgmt LOGIN PASSWORD '...' CREATEROLE CREATEDB BYPASSRLS;
GRANT pg_signal_backend TO qala_mgmt;
CREATE DATABASE qala_meta OWNER qala_mgmt;
-- qala serve runs with this: no cluster privileges, only the tables it needs in meta (step 2)
CREATE ROLE qala_app LOGIN PASSWORD '...';
```

`qala_mgmt` manages roles and databases; its credentials live only in the operator's shell and are not put into
the service's environment. A leaked service environment still reaches project data (the master key decrypts the
login passwords), but it gives no privilege to create roles / databases or manage the cluster.

For vector search (optional), install the pgvector package (`apt install postgresql-19-pgvector`); the extension
needs a superuser, and per-project setup is described in [docs/vector.md](vector.md).

Do not expose the PostgreSQL port to the internet; it should be reachable only from Qala's machine.

## 2. Build and install

```powershell
cargo build --release --locked -p qala-cli     # target/release/qala(.exe)
```

A static Linux build (one file, no glibc needed on the server) comes from the musl target. CI builds it on every
push and keeps it as the `qala-x86_64-linux-musl` artifact, with a SHA-256 file next to it:

```sh
rustup target add x86_64-unknown-linux-musl     # plus the musl-tools package (musl-gcc)
cargo build --release --locked --target x86_64-unknown-linux-musl -p qala-cli
```

Environment variables (if kept in a file, only the service account should be able to read it):

| Variable | Meaning |
|---|---|
| `QALA_META_URL` | CLI commands: `postgres://qala_mgmt:...@localhost:5432/qala_meta`; `qala serve`: the same address with `qala_app` |
| `QALA_ADMIN_URL` | `qala_mgmt`, the `.../postgres` database. CLI commands need it; `qala serve` serves requests without it, but only a `qala serve` that has it also runs the background job worker (provisioning, deletion) |
| `QALA_MASTER_KEY_FILE` | Master key file (recommended): each line is `<version> <base64 of 32 bytes>`, `#` starts a comment. The highest version is active; the others stay loaded for rotation. `qala master-key generate 1 > /etc/qala/master.keys`, then `chmod 600`. **Losing it means losing the project secrets**: back it up |
| `QALA_MASTER_KEY` | A single key instead of a file: base64 of 32 bytes (`openssl rand -base64 32`); its version is `QALA_MASTER_KEY_ID` (default 1). Cannot be combined with `QALA_MASTER_KEY_FILE` |
| `QALA_ENV` | `production`: the server will not start if `QALA_CORS_ORIGINS` is missing, or if a networked `QALA_META_URL` / `QALA_ADMIN_URL` is not `sslmode=verify-full` (loopback and Unix sockets are exempt) |
| `QALA_CORS_ORIGINS` | `https://myapp.com,https://www.myapp.com` (comma separated; no path, `*` or trailing `/`) |
| `QALA_DB_BUDGET` | Connections all projects may use at once (default 40, 2 to 10000). Leave room in PostgreSQL's `max_connections` for the meta pool, LISTEN and admin sessions. A value out of range stops the server instead of being clamped |
| `QALA_POOL_CONNECTIONS` | Connections one project pool may open (default 5, 1 to 100, not more than `QALA_DB_BUDGET`). Open pools are capped at budget ÷ this |
| `QALA_PROJECT_RPS` | Data API requests per second per project, per process (default 200, burst allowance twice that; `0`: no limit). Requests over the limit get `429` + `Retry-After` |
| `QALA_SMTP_RELAY`, `QALA_SMTP_FROM` | Optional loopback SMTP endpoint and sender for [email verification and password recovery](email.md) |
| `QALA_STORAGE_DIR` | Directory for Storage files (`<dir>/<project>/<object id>`). If neither this nor `QALA_S3_ENDPOINT` is set, the Storage endpoints are off (`404`). Meant for a single node: multiple replicas must see the same directory (shared disk). Back it up together with the database |
| `QALA_S3_ENDPOINT` | Keeps Storage files in an S3-compatible bucket instead (AWS S3, MinIO, Cloudflare R2, Backblaze B2...): `https://s3.eu-central-1.amazonaws.com`, `http://minio:9000`. Every replica can serve every file. Cannot be combined with `QALA_STORAGE_DIR`. Requests are signed with SigV4 over TLS (rustls) |
| `QALA_S3_BUCKET` | The bucket (must exist). Required with `QALA_S3_ENDPOINT` |
| `QALA_S3_ACCESS_KEY_ID`, `QALA_S3_SECRET_ACCESS_KEY` | Credentials; required. Give them only the bucket's object permissions (`GetObject`, `PutObject`, `DeleteObject`, `ListBucket`) |
| `QALA_S3_REGION` | Default `us-east-1` (MinIO and most compatible servers accept it) |
| `QALA_S3_PREFIX` | Optional key prefix, so one bucket can hold several installations (`qala/` → `qala/<project>/<object id>`) |
| `QALA_S3_PATH_STYLE` | `true` (default): `endpoint/bucket/key`, which compatible servers expect; `false`: `bucket.endpoint/key` (AWS virtual-hosted style) |
| `QALA_STORAGE_TMP` | With S3: where uploads are staged before they are sent (size limit, hash, virus scan); default the system temporary directory. Needs room for the uploads in flight |
| `QALA_BACKUP_RECIPIENTS` | `qala backup run`: age recipients (`age1…`, comma separated) the archives are encrypted to; create one with `qala backup keygen`. Only the public key belongs on the server |
| `QALA_BACKUP_DIR` | `qala backup run`: directory for archives; or `QALA_BACKUP_S3_ENDPOINT`, `_BUCKET`, `_ACCESS_KEY_ID`, `_SECRET_ACCESS_KEY`, `_REGION`, `_PREFIX`, `_PATH_STYLE` for a bucket (see [backup.md](backup.md)) |
| `QALA_BACKUP_TMP` | Work space for a backup before it is packed and stored (needs room for one uncompressed backup) |
| `QALA_BACKUP_IDENTITY_FILE` | `qala backup restore`: age identity file for encrypted archives (better passed with `--identity` on the machine that restores) |
| `QALA_PUBLIC_URL` | The server's externally visible root (`https://api.example.com`, no path). The OAuth callback URL is built from it; if unset, the OAuth endpoints are off (`404`). Details: [oauth.md](oauth.md) |
| `QALA_WEBHOOK_ALLOW_PRIVATE` | `1`: webhooks may also go to http and to local / private network addresses. **Development only**: in production (`QALA_ENV=production`) the server will not start. The webhook worker runs in every `qala serve` process; outbound https traffic must be allowed |
| `QALA_STORAGE_MAX_BYTES` | Upper limit for a single file (default 50 MiB); if the bucket's `max_bytes` is smaller, that applies. The request timeout is 30 s, so large files may be cut off on slow connections |
| `QALA_CLAMAV` | `host:port`: uploads are scanned with ClamAV (`clamd`); malicious `422`, scanner unreachable `503` ([scan.md](scan.md)). `QALA_CLAMAV_TIMEOUT_SECS` defaults to 30 |
| `QALA_SCAN` | `eicar`: a local scanner that recognizes only the test string (development); rejected in production |
| `QALA_TRUSTED_PROXIES` | Reverse proxies allowed to set `X-Forwarded-For`, besides loopback: comma-separated addresses or CIDR ranges (`172.16.0.0/12`). Needed when the proxy runs on another host or in another container; otherwise every client counts as the proxy's address for the IP and sign-in limits |
| `QALA_METRICS_TOKEN` | Turns on `GET /metrics` (Prometheus text format: requests by status class, duration histogram, in-flight requests, open project pools `qala_tenant_pools`, free and total connection budget `qala_db_budget_available` / `qala_db_budget_total`, job queue depth `qala_jobs_pending` / `qala_jobs_dead` counted every 15 s). The scraper sends `Authorization: Bearer <token>`; at least 16 characters. Counters are per process |

```powershell
qala doctor                        # checks environment, connections and role privileges; says what to fix
qala migrate                       # then the grants below
qala project create myapp          # "project 1 ready"
qala db push 1 schema.sql
qala keys create 1                 # qala_pk_v1_1_... → to the client
qala keys create 1 --secret --expires-days 90   # qala_sk_v1_1_... → only to your own server (bypasses RLS)
qala keys revoke qala_pk_v1_1_...  # disables a leaked key (within 60 s); use --id if you no longer have the key
qala secrets scan .                # before deploying: is there an sk key in the files?
qala usage 1 --days 7              # daily rest / auth / 429 counts (UTC)
qala project upgrade 1          # in later versions, for existing projects
qala project cors 1 https://myapp.com   # for this project only; --clear falls back to QALA_CORS_ORIGINS
qala serve --listen 127.0.0.1:8080   # QALA_META_URL with qala_app, no QALA_ADMIN_URL
```

After `qala migrate`, as `qala_mgmt` in `qala_meta` (if a new version adds tables to meta, its release notes list
the extra grants):

```sql
GRANT CONNECT ON DATABASE qala_meta TO qala_app;
GRANT SELECT ON projects, project_secrets, api_keys, signing_keys, refresh_tokens TO qala_app;
GRANT INSERT ON signing_keys TO qala_app;
GRANT INSERT, UPDATE, DELETE ON refresh_tokens TO qala_app;
GRANT UPDATE (last_used_at) ON api_keys TO qala_app;
GRANT SELECT, INSERT, UPDATE ON usage_daily TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON idempotency_keys TO qala_app;
GRANT SELECT, UPDATE ON webhooks TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON webhook_deliveries TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON mfa_totp, mfa_recovery_codes, mfa_challenges TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON privacy_requests TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON passkeys, webauthn_challenges TO qala_app;
GRANT SELECT ON plugins TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON nodes, rate_counters TO qala_app;
GRANT SELECT ON oauth_providers TO qala_app;
GRANT SELECT, INSERT, DELETE ON oauth_states, oauth_codes TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON email_actions TO qala_app;
```

If an `sk` key leaks: `qala keys rotate <key> --overlap-hours 0` (or `revoke`), then put the new key on the
server. For a planned change, the overlap (at most 24 hours) lets the old and new keys work side by side.

## 3. HTTPS: Caddy (automatic certificates)

```
api.myapp.com {
    reverse_proxy 127.0.0.1:8080
}
```

## Container image

`deploy/Dockerfile` builds a small image that runs `qala serve` as an unprivileged user on port 8080:

```sh
docker build -f deploy/Dockerfile -t qala .
docker run --env-file /etc/qala/env -p 127.0.0.1:8080:8080 qala
docker run --env-file /etc/qala/env --rm qala migrate     # CLI commands use the same image
```

Inside a container the proxy is not loopback, so set `QALA_TRUSTED_PROXIES` to the proxy's address or network.
Keep the master key file outside the image (a read-only mount or a secret). `deploy/Caddyfile` is an example
proxy config that also keeps `/metrics` off the internet.

## 4. Running as a service

**Linux (systemd)**, `/etc/systemd/system/qala.service`:

```ini
[Service]
ExecStart=/usr/local/bin/qala serve --listen 127.0.0.1:8080
# only QALA_META_URL (qala_app), QALA_MASTER_KEY_FILE, QALA_ENV, QALA_CORS_ORIGINS
EnvironmentFile=/etc/qala/env
User=qala
Restart=on-failure
```

**Windows:** with [NSSM](https://nssm.cc) (`nssm install qala C:\qala\qala.exe serve --listen 127.0.0.1:8080`,
set the environment variables with `nssm set qala AppEnvironmentExtra ...`) or a "run at startup" task in Task
Scheduler.

## 5. Master key rotation

The master key only wraps the project data keys (DEKs). Rotation rewraps every DEK with the new key; project
secrets (login passwords, JWT signing keys) are not re-encrypted, so there is no downtime.

```sh
qala master-key generate 2 >> /etc/qala/master.keys   # the file now has 1 and 2; 2 is active
# 1) Restart every qala serve replica: new secrets are wrapped with 2, old ones decrypted with 1.
qala master-key rotate                                 # QALA_META_URL with qala_mgmt; safe to rerun
qala master-key status                                 # "version 1: 0 secrets (loaded, unused)"
# 2) Delete version 1's line from the file (keep a separate backup of it), restart the servers.
```

- Order matters: if `rotate` runs before the servers start with the new ring, a server with the old ring cannot
  decrypt the rewrapped rows (`master key version 2 is not loaded`).
- `rotate` writes each batch (default 500 rows, `--batch`) in its own transaction. If the old key was loaded
  wrongly, it stops at the first row it cannot decrypt; that batch rolls back, earlier batches stay.
- `qala doctor` reports an error if any secret is wrapped with a version not in the ring, and a warning if
  secrets remain on an old version.

## Known limits

- Sign-in and second-factor limits are shared by all `qala serve` nodes through meta (see [cluster.md](cluster.md)). The
  per-IP request limit below is still per process.
- The IP limit (password / token endpoints, 30 per minute per project and IP) is in-process. The client IP is
  read from `X-Forwarded-For` only when the proxy is on the same machine (loopback) or listed in `QALA_TRUSTED_PROXIES`. Caddy adds it itself;
  nginx needs `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, otherwise everyone counts as one IP.
- Backups: `qala backup run --all --every 6h` (encrypted archives with retention) or `qala backup create` per project (see [backup.md](backup.md)); for the meta database, `pg_dump` (its version must match the server) and the master key file (including old versions from rotation, if the backup predates it). For Storage files to be included in the backup, give the CLI the same storage settings as the server (`QALA_STORAGE_DIR` or `QALA_S3_*`).
- Sign-out is announced to the other nodes over the cluster channel and takes effect at once; the 15 s refresh of the in-process `tv` cache is only a fallback for when that channel is down.
- After installing a new binary, run `qala migrate` first (without the new meta columns, browser calls are rejected).
- A new Qala version may add tenant objects (e.g. `auth.*` functions). After installing the new binary, run
  `qala project upgrade <id>` once for every active project (safe to rerun, does not touch user tables);
  otherwise the related feature (e.g. sign out, password change) fails on older projects.

## Password policy editing

After `qala migrate`, run the following as the management role in the meta database **only if**
operators will delegate [password policy editing](admin.md#password-policy) to project keys.

```sql
GRANT UPDATE (password_policy_version, password_signup, password_min_chars) ON projects TO qala_app;
```

Keep `password_policy_editable` writable only by the management role. Each project starts with
delegation disabled. The application enforces this flag and matches the expected version on writes.
These column privileges apply to all rows, so protect the database credentials separately.
