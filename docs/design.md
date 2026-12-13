# Qala Rust Variant: Project Design

**Updated:** 30 November 2026 · Single design document: product design, the Rust implementation and the v2.3 research findings in one place.

## Summary

**Qala** (working name, Azerbaijani for "fortress") is a free and open-source backend platform built on PostgreSQL that runs as a single binary. Developers connect their own site with a few lines of SDK code; auth, a data API, rate limiting, realtime and file storage come ready to use.

Core decision: **a single binary written in Rust + PostgreSQL as the only dependency.** No Redis, no Kong, no separate auth service and no 10+ containers.

| Metric | Target | Comparison |
| --- | --- | --- |
| Number of running processes | 1 binary + PostgreSQL | Supabase self-host: 11-12 containers |
| Idle RAM (Qala process) | < 25 MB | Supabase: 4 GB minimum, 8 GB+ recommended |
| Required external services | None (SMTP optional) | Supabase: without SMTP, signup returns a 500 error |
| Installation | `qala serve` or a single docker-compose | — |

Three design principles:

1. **Secure by default.** No table is exposed unless explicitly allowed.
2. **Self-host and cloud are the same product.** No feature gap; multiple projects are available in self-host too.
3. **Rate limiting and observability are first-class features.** No need to add an external gateway.

### Three core gains from Rust

1. **Security rules move into the compiler.** Rules such as "an unauthenticated request cannot reach the database" and "user input cannot become an SQL identifier" are type errors, not tests.
2. **Part of the logic moves inside PostgreSQL.** The optional `qala` extension, written with pgrx, speeds up RLS helpers and makes the security audit callable from SQL.
3. **Safe plugin system.** User hooks run as WebAssembly in a sandbox with memory and CPU limits.

The cost: development is noticeably slower and compile times are long; reading and maintaining the code requires serious Rust learning (expect a few months for someone new to the language).

## v2: Changes after review

After the Gemini and Qwen reviews the security foundation changed: roles became project-prefixed, connections joined a global budget, and project creation was tied to an outbox. In the Rust variant most of these rules are enforced at the type level.

| Change | Why | How Rust enforces it |
| --- | --- | --- |
| Roles `p_<id>_*`, one login role per project | PostgreSQL roles are cluster-wide; the shared `qala_user` in v1 would break isolation | Role names are produced only by `ProjectRoles::for_project(ProjectId)` |
| `REVOKE CONNECT, TEMP ... FROM PUBLIC` | A new database grants everyone permission to connect | Provisioning steps in a single function, covered by integration tests |
| `FORCE ROW LEVEL SECURITY` + explicit `WITH CHECK` + column privileges | The table owner is not subject to RLS; enabling it at table level is not enough | Policy templates in `qala-policy`, linter rule |
| Global connection budget + LISTEN refcount | LISTEN is tied to a database; a persistent connection per project exceeds `max_connections` | `ScopedTx` cannot be built without a budget permit (`BudgetPermit`) |
| Project creation / deletion via outbox + reconciler | `CREATE DATABASE` cannot run inside a transaction | `qala-jobs` crate |
| Tenant migration runner | Existing projects must be updated on version upgrade | `qala-tenant` crate |
| Per-project `iss` / `aud`, `tv` in the JWT | Token mix-ups between projects, session revocation | `Ctx<Authed>` is built only from `VerifiedClaims` whose project matches the request's project |
| Refresh token grace window (default 30 s in v2.3) | Mobile clients that refresh in parallel would be logged out for no reason | — |
| Auth rate limit and minimum API key in Phase 1 | Ordering mistake in the roadmap | — |
| One-time ticket for realtime | The browser WebSocket API cannot send custom headers | — |
| Local GCRA as the first line, Postgres only for quota leasing | Writing to the database on every request does not scale | `RateStore` trait |
| Request logs are not written to Postgres, security events are partitioned | Table bloat | `qala-housekeeping` |
| `qala doctor` + self-managed / managed profiles | Some privileges are missing on managed Postgres | `qala-doctor` |

Already present in v1 of this variant: a single database gate via `ScopedTx`, the Argon2 semaphore, a bounded queue and backpressure in realtime.

**Withdrawn v1 claims:** "database isolation makes leaks structurally impossible" and "one project cannot slow down the others". The new text states clearly what is guaranteed and what is not.

**Rejected suggestions:** Valkey for realtime data distribution (NOTIFY already reaches all nodes); putting `CONNECTION LIMIT` on the `NOLOGIN` role (has no effect, it goes on the login role); `int8` as string by default (default is number for PostgREST compatibility).

**Deferred until after v0.2:** cross-cluster placement, read replicas, per-user key deletion for KVKK, a Supabase compatibility mode, signed claims (possible with the pgrx extension).

## Gaps in existing projects

The biggest gap: Supabase is powerful but heavy and leaves security to the user; PocketBase is lightweight but is not PostgreSQL and is locked to a single server; Appwrite abstracts SQL away.

| Project | Gap | Concrete impact |
| --- | --- | --- |
| [Supabase](https://www.upguard.com/blog/everything-everywhere-systemic-data-exposure-in-supabase-apps) | Security depends on RLS being set up correctly; tables in the `public` schema are exposed to the API by default | In September 2026 UpGuard found readable tables in 16,326 Supabase databases ([BleepingComputer](https://bleepingcomputer.com/news/security/misconfigured-supabase-apps-expose-data-in-over-16-000-databases)); CVE-2025-48757, originating from Lovable, affected 170+ apps |
| [Supabase](https://adhdecode.com/articles/supabase/supabase-rate-limiting-api/) | No configurable per-user / per-endpoint rate limit for the data API | Developers have to add external gateways such as Cloudflare or Zuplo, or Edge Function proxies ([Zuplo](https://www.zuplo.com/blog/2023/01/09/per-user-rate-limit-for-supabase)) |
| [Supabase](https://supabase.com/docs/guides/hosting/docker) | Self-host is heavy: 11-12 containers, 4 GB RAM minimum | Does not run on a small VPS; high update and maintenance burden |
| [Supabase](https://github.com/supabase/supabase-js/issues/1581) | Feature gap between self-host and cloud (logs, multiple projects) | Single project in self-host; no multiple organizations/projects |
| [Supabase](https://learnwithhasan.com/guide/self-host-supabase/) | Signup flow does not work without SMTP configured | Signup returns a 500 error right after installation |
| [PocketBase](https://news.lavx.hu/article/pocketbase-vs-supabase-architectural-trade-offs-in-backend-as-a-service) | SQLite-based: single writer, vertical scaling only | Write load becomes a bottleneck at a few hundred operations per second; no horizontal scaling |
| [PocketBase](https://www.opentechhub.io/pocketbase/) | No PostgreSQL support planned; single maintainer | Postgres extensions, advanced SQL and replication are unavailable |
| [Appwrite](https://www.rapidevelopers.com/md/vs/appwrite-vs-supabase) | Document-style abstract data model (on MariaDB), no full SQL | Complex relational queries and migration are hard |
| [Appwrite](https://checkthat.ai/brands/appwrite/alternatives) | High self-host resource usage, scaling is laborious | Problem reports on servers with 4 GB RAM |

Common gap: none of them offers the combination of **"the full power of PostgreSQL + PocketBase-level lightness + security by default + built-in rate limiting"**. Qala targets exactly this gap.

## Differentiation: solutions to the gaps

Each gap has a concrete design decision; these are the product's main selling points.

| Gap | Qala's solution |
| --- | --- |
| Tables are open by default, RLS can be forgotten | **Deny-by-default:** A new table is invisible in the API. Exposing a table requires choosing at least one policy (templates: "owner only", "everyone reads, owner writes", "signed-in users only"). Enabling RLS is automatic. |
| Misconfiguration goes unnoticed | **Security auditor (linter):** Runs continuously in the console and the CLI. Warns about cases such as an exposed table without a policy, a SECURITY DEFINER function in an exposed schema, or a missing `search_path`; critical findings block publishing. |
| Secret key leaks to the browser | **Key separation:** `pk_` (publishable) and `sk_` (secret) prefixes. An `sk_` key is rejected on requests that carry an `Origin` header (coming from a browser) and the event is written to the audit log. This is not a security guarantee but a brake on accidental leaks; the real protection is scoped (limited to tables and operations), short-lived and instantly revocable sk\_ keys. |
| No rate limiting | **Built-in rate limiting:** Rules at IP, project, key, user and endpoint level are configured from the console. No Redis needed. |
| Risk of data leaks through realtime | **Realtime is checked with RLS:** A change notification carries only the primary key; the server re-reads the row with each subscriber's own privileges. Nobody sees anything they are not allowed to see. |
| Self-host is heavy | **Single binary:** Auth, API, realtime, storage and the console run in the same process. The only external dependency is PostgreSQL. |
| Single project in self-host | **Multiple projects everywhere:** One Qala server hosts unlimited projects; each project is a separate PostgreSQL database. |
| Signup is broken without SMTP | **Developer inbox:** If no SMTP is configured, emails are shown in the console. In production mode SMTP is required and checked during setup. |
| No PostgreSQL, or PostgreSQL abstracted away | **Full PostgreSQL:** Users use their own tables, functions and extensions; Qala manages only the `auth`, `storage` and `qala` schemas. |

Additional differentiation opportunity: the console and documentation are multilingual, including Turkish and Azerbaijani. None of the competitors targets this market.

## Where Rust's strengths are used

Every Rust feature is tied to a concrete security or performance gain; nothing is added "because it is Rust".

| Rust strength | Counterpart in the design | Gain |
| --- | --- | --- |
| Typestate | `Request<Anon>` → `Request<Authed>` transition; database access is possible only with the authenticated type | A handler that skips authentication does not compile |
| Newtype | `ProjectId`, `UserId`, `ApiKeyId` are distinct types | Passing a project id instead of a user id is a type error |
| Type with a hidden constructor (`Ident`) | An SQL identifier can be produced only from the schema cache | Structural protection against SQL injection |
| `secrecy` + `zeroize` | Keys and tokens live in `Secret<T>`; they cannot be logged and are wiped from memory | Leaking secrets becomes harder |
| sqlx compile-time checks | Static queries to the meta DB and system schemas are compiled against the real schema | Column name / type errors are caught before running |
| Pure (IO-free) parser crate | The query language parser is a separate crate with no network/DB dependency | Tested with millions of random inputs via cargo-fuzz |
| Memory management without GC | The response body is streamed as JSON bytes coming from Postgres | Low RAM, stable latency |
| pgrx | The Postgres extension is written in Rust | Fast RLS with a claim cache, security audit from SQL |
| wasmtime | User hooks in a WASM sandbox | Safe plugins in any language |
| Cargo features | `realtime`, `storage`, `hooks`, `oauth` are separate features | Unneeded code does not enter the binary |
| Type sharing (ts-rs) | API types are generated from Rust to TypeScript | The SDK and the console always match the server |

## Technology and licenses

All crates are under MIT, Apache-2.0 or similar permissive licenses. rustls is used instead of OpenSSL; a fully static binary is built with musl without C dependencies.

| Layer | Crate | License | Note |
| --- | --- | --- | --- |
| Async runtime | tokio | MIT |  |
| HTTP | axum + tower + tower-http | MIT | Middleware as `tower::Layer` |
| TLS | rustls | Apache-2.0 / MIT / ISC | No OpenSSL |
| Postgres | sqlx (postgres, runtime-tokio, rustls) | MIT / Apache-2.0 | Compile-time checks, `PgListener`, `QueryBuilder` |
| Migration | `sqlx::migrate!` | MIT / Apache-2.0 | SQL files embedded in the binary |
| Serialization | serde, serde\_json | MIT / Apache-2.0 |  |
| Request validation | garde | MIT / Apache-2.0 | Fixed-shape request bodies: `#[derive(Validate)]` + `serde(deny_unknown_fields)`, errors mapped to `ApiError` in one place. Dynamic table rows are validated with the schema cache |
| Password hashing | argon2 (RustCrypto) | MIT / Apache-2.0 | Argon2id |
| JWT | ring (JWS compact format in `qala-auth/jwt.rs`) | ISC / Apache-2.0 | EdDSA (Ed25519) only; see D3 |
| Secret values | secrecy, zeroize | MIT / Apache-2.0 |  |
| OAuth | oauth2 | MIT / Apache-2.0 | PKCE |
| Rate limiting | governor | MIT | Ready-made implementation of the GCRA algorithm |
| WebSocket | axum `ws` (tokio-tungstenite) | MIT |  |
| File storage | object\_store | Apache-2.0 | Local disk, S3, R2, MinIO behind one interface |
| Email | lettre | MIT |  |
| WASM hooks | wasmtime | Apache-2.0 (with LLVM exception) | Fuel and memory limits |
| Postgres extension | pgrx | MIT | Optional `qala` extension |
| Logging | tracing, tracing-subscriber | MIT | JSON logs, spans |
| Metrics | metrics, metrics-exporter-prometheus | MIT | `/metrics` |
| Configuration | figment | MIT / Apache-2.0 | env + TOML |
| Error types | thiserror, anyhow | MIT / Apache-2.0 |  |
| CLI | clap | MIT / Apache-2.0 |  |
| TS type generation | ts-rs | MIT | SDK and console types |
| Testing | proptest, cargo-fuzz, testcontainers | MIT / Apache-2.0 |  |

The console is written as a separate application with **Svelte 5 + Vite**. A fully Rust console with Leptos is possible, but the WASM bundle would be larger and development slower; type sharing is already covered by ts-rs.

Version pins are in the "v2.3" section. Suggested license for Qala itself: **Apache-2.0** (includes patent protection) or MIT.

## Architecture


Every request first passes through the same security chain, then goes to the relevant module. Modules reach the database only through `ScopedTx` and external services only through adapter traits. Both gates are enforced by the type system; a module cannot use a raw connection or a provider-specific client.

## Cargo workspace layout

The project is split into small crates inside a single Cargo workspace. The goal is twofold: the compiler enforces the direction of dependencies (for example `qala-query` can never access the database), and crates that do not change are not recompiled.

```text
qala/
├── Cargo.toml                     # [workspace], shared dependency versions, features
├── crates/
│   ├── qala-types/                # newtypes, Ident, RoleName, VerifiedClaims, Secret wrappers,
│   │                              # ApiError + SQLSTATE mapping; TS types via ts-rs; no IO
│   ├── qala-query/                # PURE: grammar-based parser -> AST -> parameterized SQL
│   │   └── fuzz/                  # cargo-fuzz targets
│   ├── qala-db/                   # sqlx: meta DB, TenantPool + global connection budget, ScopedTx,
│   │                              # schema cache (version counter + TTL)
│   ├── qala-settings/             # typed setting definitions, JSON Schema, scope resolution, security floors
│   ├── qala-tenant/               # role + DB provisioning steps, tenant migration runner
│   ├── qala-jobs/                 # outbox (pending_ops), SKIP LOCKED workers, leader lock, reconciler
│   ├── qala-housekeeping/         # partition creation, DETACH/DROP, retention policies
│   ├── qala-auth/                 # argon2 + semaphore, JWT/JWKS (iss/aud/kid/tv), refresh + grace, OTP, OAuth
│   ├── qala-ratelimit/            # governor (local GCRA), quota leasing, RateStore trait
│   ├── qala-realtime/             # ticket, LISTEN refcount, batched reads, change_log, backpressure
│   ├── qala-storage/              # object_store, quota, GC, processing pipeline, signed URLs
│   ├── qala-egress/               # SSRF-protected HTTP client for webhook / OAuth / plugin fetch
│   ├── qala-hooks/                # wasmtime host, plugin manifest, fuel/memory limits
│   ├── qala-cron/                 # scheduler and user queues (on top of qala-jobs)
│   ├── qala-mcp/                  # MCP server for AI agents
│   ├── qala-messaging/            # email, SMS, push adapters
│   ├── qala-attest/               # Play Integrity, App Attest
│   ├── qala-teams/                # teams, memberships, invitations
│   ├── qala-fieldcrypto/          # Encrypted<T>, blind index, key rotation
│   ├── qala-firewall/             # IP / CIDR / country rules
│   ├── qala-backup/               # backup / restore / update
│   ├── qala-forms/                # public forms, submissions, spam box
│   ├── qala-abuse/                # bot protection: ChallengeToken, PoW, honeypot, risk score, CaptchaVerifier
│   ├── qala-mail/                 # lettre + developer inbox
│   ├── qala-policy/               # RLS templates (FORCE + WITH CHECK), column privileges, linter
│   ├── qala-doctor/               # preflight, cluster health, meta <-> pg_database <-> blob reconciliation
│   ├── qala-server/               # axum router, tower layers, handlers, admin API, graceful shutdown
│   └── qala-cli/                  # clap: serve, migrate, project, keys, admin, gen types, doctor
├── pg-extension/                  # pgrx crate: `qala` Postgres extension (built separately, optional)
├── hook-sdk/rust/                 # SDK + examples for writing WASM plugins
├── migrations/{meta,tenant}/      # versioned SQL migrations (expand/contract, N-1 compatible)
├── console/                       # Qala Console: separate Svelte app, uses only the Management API
├── sdk/js/                        # @qala/js; types generated from qala-types
├── deploy/                        # Dockerfile (scratch + musl), compose, systemd, Caddyfile
├── docs/                          # user documentation + threat model + runbooks
├── tests/                         # PG 19 tests, RLS test matrix, crash injection, N-1 upgrade
├── deny.toml                      # cargo-deny: license and security policy
└── .sqlx/                         # sqlx query cache for offline builds
```

Dependencies point one way: `qala-types` ← `qala-query` ← `qala-db` ← other modules ← `qala-server` ← `qala-cli`. Modules do not import each other; shared needs come through `qala-types` or `qala-db`.

Feature example: `cargo build --release --no-default-features --features auth,rest` produces the smallest binary containing only auth and the REST API.

## Security through the type system

The root of the Supabase leaks is "forgetting a step". In this variant the five most critical rules cannot be forgotten, because the code does not compile when they are.

### 1. A single gate to the database: `ScopedTx`

The tenant pool never hands out raw connections. The only way to run a query is a transaction opened from the request context that always sets the role and the claims.

```rust
pub struct Anon;
pub struct Authed { pub user: UserId, pub claims: VerifiedClaims }
pub struct Service { pub key: ScopedKey }        // only from a verified, scoped sk_ key

pub trait RoleState { fn role<'r>(&self, roles: &'r ProjectRoles) -> &'r RoleName; fn claims_json(&self) -> Option<String>; }

pub struct Ctx<S: RoleState> { pub project: ProjectId, pub state: S }

impl TenantPool {
    // `acquire()` is not public. This is the only gate:
    pub async fn begin<S: RoleState>(&self, ctx: &Ctx<S>) -> Result<ScopedTx<'_>, DbError> {
        let permit = self.budget.acquire_timeout(Duration::from_millis(250)).await?; // otherwise 503
        // BEGIN;
        // SET LOCAL ROLE <p_<id>_anon | _user | _service>;
        // SELECT set_config('request.jwt.claims', $1, true);
        // SET LOCAL search_path = public, auth, storage;
        // SET LOCAL statement_timeout = '8s'; SET LOCAL lock_timeout = '2s';
        // ScopedTx { tx, _permit: permit }  -> the permit returns to the budget on drop
    }
}

// A handler that requires a session asks for it explicitly in its signature.
// On a request without a session the axum extractor returns 401; the handler never runs.
async fn update_profile(ctx: Ctx<Authed>, State(app): State<App>, Json(body): Json<ProfilePatch>) -> ApiResult<Json<User>> { ... }
```

A `ScopedTx` dropped without a commit rolls back automatically; an integration test verifies that a connection returned to the pool has an empty role and empty claims.

### 2. SQL identifiers: `Ident`

The field of the `Ident` type is private and cannot be constructed from outside. The only way to turn a name the user wrote in the URL into an `Ident` is to look it up in the schema cache. The SQL builder accepts only `Ident`.

```rust
pub struct Ident(Box<str>);                        // private field, no `From<&str>`

impl SchemaCache {
    pub fn table(&self, raw: &str) -> Option<TableRef<'_>> { ... }   // exposed tables only
}
impl TableRef<'_> {
    pub fn column(&self, raw: &str) -> Option<&Ident> { ... }
}

// The parser works with raw names, the resolver turns them into Ident:
// parse(url) -> Query<RawName>  --resolve(&cache)-->  Query<Ident>  --build()-->  (sql, params)
```

Result: for user input to enter SQL text as an identifier, someone has to deliberately write a line that breaks this rule; it stands out immediately in code review.

### 3. Secret values: `Secret<T>`

API keys, refresh tokens, signing keys and the SMTP password are carried inside `secrecy::SecretString`. `Debug` output prints `[REDACTED]`, `Serialize` is not implemented, and the value is wiped with `zeroize` when dropped. The only thing that can be written to the database is the `TokenHash([u8; 32])` type; code that tries to store a raw token does not compile.

### 4. Newtypes and error types

- `ProjectId`, `UserId`, `SessionId`, `ApiKeyId` are distinct types; they cannot be swapped for one another.
- `ApiError` is a single enum and implements `IntoResponse`. Internal error details (SQL error, file path) go only to the log; the client sees `code` and `request_id`.

### 5. Project context: `ProjectRoles` and `VerifiedClaims`

Both critical rules from v2 are tied to types: role names cannot be written by hand, and one project's token cannot be used in another project.

```rust
pub struct RoleName(Box<str>);                     // hidden constructor

pub struct ProjectRoles { login: RoleName, anon: RoleName, user: RoleName, service: RoleName,
                          sql: RoleName }  // separate login: free SQL
// no owner field: the API path can never reach the migration role

impl ProjectRoles {
    pub fn for_project(id: ProjectId) -> Self { /* p_<id>_login, p_<id>_anon, ... */ }
}

pub struct VerifiedClaims { project: ProjectId, sub: UserId, tv: u32, kid: KeyId, exp: UnixTime }

impl JwtVerifier {
    // The only constructor. EdDSA only, kid required, iss and aud must equal the request's project.
    pub fn verify(&self, token: &str, expected: ProjectId) -> Result<VerifiedClaims, AuthError> { ... }
}
```

Because `Ctx<Authed>` can only be built from `VerifiedClaims`, the project match is checked in one place, on every request. No type carries a `role` claim; the role is derived from the key type and the session.

## Modules

Each module is a separate crate; all of them run in the same process and reach the database only through `ScopedTx`.

### Auth

- **Password:** Argon2id (m=19 MiB, t=2, p=1) on `spawn_blocking`. Semaphore permits are computed from RAM (`permits = RAM / (2 × 19 MiB)`); the excess waits in a short queue or gets 429. IP and email rate limits before hashing; a dummy hash for a nonexistent user; length and content rules are in the password policy below.
- **Access token:** 15 min, EdDSA only, `kid` required, `iss = https://<host>/p/<id>`, `aud = <project_id>`, per-project JWKS. Public keys are held with `ArcSwap`; on rotation the old `kid` stays valid for at least the access token lifetime.
- **Session revocation:** `tv` in the JWT. A password change, a ban and "sign out of all sessions" increment it; Qala's own endpoints compare it with the in-memory version. The 15 min window in external JWKS verification is an accepted risk.
- **Refresh token:** only the hash is stored, it rotates on every use. The family is locked with `FOR UPDATE`; if the old token comes again within the grace window (default 30 s) the same new pair is returned, and reuse outside the window revokes the family.
- **Cookie mode:** `__Host-qala_sess_<pid>`, Secure, `Path=/`, no `Domain`; CSRF token or `Sec-Fetch-Site` check on state-changing requests.
- **Email, OTP, OAuth:** email is `citext` + unique; on email change both addresses are verified; one-time codes are consumed atomically (`UPDATE ... WHERE used_at IS NULL RETURNING`); the last step of a magic link is a POST (email security scanners that GET the link cannot burn the token); OAuth account linking only with a verified email, PKCE + state + nonce, redirect allowlist.
- **Admin:** no default password (`qala admin create`), admin MFA is required.

#### Password policy

Qala follows the password rules of [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators) (July 2025): length and blocklist checks are required, an uppercase / digit / symbol mix is not. The rules apply equally to end-user accounts and console admin accounts.

| Rule | Qala's implementation | Rationale |
| --- | --- | --- |
| Minimum length | Default **15 characters**. A project can set 8-64; below 15 is accepted only if the project requires MFA for all users. Console admin accounts: default 15 + required MFA | NIST: at least 15 with a single factor, at least 8 with MFA |
| Maximum length | **128 characters** and at most 1 KB (UTF-8); configurable, floor of at least 64 | NIST requires allowing at least 64; the upper bound prevents resource exhaustion attacks through Argon2 |
| Character class requirement | **None** (default); enabling it counts as breaching a security floor | NIST forbids it; the requirement pushes users toward predictable patterns such as `Password1!` |
| Allowed characters | All printable ASCII, space and Unicode (including ə, ı, ş, ğ, emoji); passphrases are supported | Long and memorable passwords, local language |
| Rejected characters | Control characters (null byte, line break, tab) | Invisible and behave inconsistently |
| Length counting and normalization | 1 character per Unicode code point; NFC normalization before hashing | The same password gives the same result on different keyboards and devices |
| Blocklist (required) | A list of common passwords embedded in the binary (about 100,000, sourced from SecLists) + context-specific words: project name, site domain, the user's email name, "qala". The password is compared as a whole. The project can extend the list | Required by NIST |
| Breached password check | Optional, off by default: Have I Been Pwned k-anonymity (only the first 5 characters of the SHA-1 hash are sent) | Catches passwords used in real attacks |
| Periodic change | **None**; a change is forced only on evidence of a leak | NIST forbids it |
| Hints and security questions | **None** | NIST forbids them |

- **UI (SDK components and console):** pasting and password managers are supported; there is a show / hide button. The strength meter (zxcvbn-ts) is guidance only; the rejection decision is made by length and the blocklist. Error messages are clear: "Must be at least 15 characters", "This password is too common, choose another one".
- **Password change:** the current password is required; a successful change increments `tv`, closes other sessions and sends the user a notification email.
- **Password reset:** 32-byte random token, valid for 30 min, single use, only its hash in the database; all sessions are closed after a reset.
- **Failed attempts:** IP + email rate limit and increasing delay. After 100 consecutive failed attempts on the same account, password sign-in is locked (the NIST upper bound); the lock is lifted with the link in an email. The lock affects only password sign-in; this prevents an attacker from making someone else's account completely unusable.
- **Storage:** Argon2id (m=19 MiB, t=2, p=1) + optional pepper (HMAC with a secret derived from the master key). With the pepper on, if only the database leaks, the hashes cannot be attacked offline.

**Implementation in Rust:** a password never travels as a bare `String`. The only constructor applies the policy and returns the error as a type; the hash function accepts only `Password`, so hashing an unvalidated password does not compile.

```rust
pub struct Password(SecretString);                 // Debug: [REDACTED], no Serialize, zeroize on drop

pub enum PasswordError { TooShort { min: u8 }, TooLong, ControlChar, Blocklisted, Breached }

impl Password {
    pub fn parse(raw: SecretString, policy: &PasswordPolicy, ctx: &BlocklistCtx) -> Result<Self, PasswordError> {
        // 1) NFC (unicode-normalization)  2) code point count  3) control characters
        // 4) embedded list + context words  5) optional HIBP
    }
}

pub async fn hash(pw: &Password, pepper: Option<&Pepper>) -> PasswordHash { ... }  // semaphore + spawn_blocking
```

At build time the blocklist is converted into an `fst` set (MIT / Unlicense) and embedded in the binary; 100,000 passwords take a few hundred KB compressed and are queried without extra allocation.

### Data API

- **Exposing a table:** `ENABLE` + `FORCE ROW LEVEL SECURITY`; templates generate `USING` and an explicit `WITH CHECK`; `auth.uid()` is always wrapped as `(SELECT auth.uid())`.
- **Single database gate:** queries run only through `ScopedTx`; a dirty connection returned to the pool is destroyed.
- **Column privileges:** operation × column matrix; columns marked sensitive are not included in `INSERT` / `UPDATE` privileges.
- **Escape hatches closed:** views only if `security_invoker = true`; materialized views cannot be exposed; for partitions only the parent table; RPC through an allowlist, fixed `search_path` in `SECURITY DEFINER` functions.
- **Unfiltered write block:** unfiltered `PATCH` / `DELETE` is rejected (except with `?confirm=all`), with an upper bound on the number of affected rows.
- **Zero-copy JSON:** the query is wrapped as `SELECT coalesce(json_agg(_q), '[]')::text FROM (<query>) _q`; Rust forwards the bytes without parsing. For CSV export the `COPY ... TO STDOUT` stream is connected directly to the HTTP body.
- **Query limits:** embed depth 3, joins 5, rows 1,000, body 1 MB, time 8 s; keyset pagination; bulk inserts are split by the 65,535 parameter limit; `ETag` / `If-Match`; `Idempotency-Key`.
- **Error mapping:** the SQLSTATE → HTTP table is a single `match` in `qala-types` (for example `22P02` → 400, `23505` → 409, `57014` → 504); unique violations under RLS are reduced to a generic message.
- **Schema cache:** event trigger NOTIFY + `qala.schema_version` counter + 60 s TTL; in the managed profile only the counter is polled. If sqlx's prepared statement cache returns `0A000` after DDL, it is cleared and the request is retried once.
- The `qala-query` parser is IO-free; fuzz and property tests are concentrated here.

### Rate limiting

- **Local GCRA as the first line:** the keyed limiter of the `governor` crate; a single 64-bit state per key, expired entries are cleaned up periodically. On a single node it never touches the database.
- **Multiple nodes:** the Postgres implementation of the `RateStore` trait leases quota from an `UNLOGGED` table, about 10% of the limit at a time; global and IP limits are split across 16 rows. If the extension is installed, a shared memory implementation (Phase 6).
- **Clock and IP:** a monotonic clock (`Instant`) locally, the database clock in the shared store; `X-Forwarded-For` only from trusted proxies, IPv6 /64 grouping.
- The rule engine is a `tower::Layer`; rule layers and the `RateLimit-*` headers did not change.

### Realtime

- **Connection:** `POST /v1/realtime/ticket` → a ticket valid for 30 s, single use, bound to the project (32 random bytes, only its hash is stored); it is used in the WebSocket URL.
- **LISTEN refcount:** `PgListener` is opened only for a project with active subscribers and closed 30 s after the last subscriber leaves; a separate, hard `listen_budget`.
- **Batched reads:** a notification carries only the primary key; subscribers are grouped by privilege fingerprint, one read per group (`pk = ANY($1)`), events are coalesced over 20-50 ms.
- **DELETE:** a trigger writes the old row to `qala.change_log`; privileges are evaluated against this copy. The same table is the webhook source and the resume point.
- **Backpressure:** a bounded queue per subscriber (`tokio::sync::mpsc` capacity); when it fills, events are dropped and a resync signal is sent. Delivery guarantee: at most once + resync.
- **NOTIFY queue:** `pg_notification_queue_usage()` is monitored with an alert; if it fills, writes in the cluster fail. The LISTEN connection is not held in a long transaction.
- **Multiple nodes:** data changes already reach all nodes via NOTIFY; for presence and broadcast an `UNLOGGED` table + heartbeat (Valkey optional).
- **Privilege change:** the token is refreshed over the WebSocket; the subscription drops when a policy changes or the user is banned.

### Storage

- Upload: pending row → streamed write (the file is not buffered in memory) → completion; quota is deducted atomically in the same transaction.
- Orphan file cleanup and an S3 multipart lifecycle rule; when a project is deleted its blobs are cleaned up through the outbox.
- Network errors: retries use `object_store`'s own `RetryConfig`, timeouts use the client settings; no separate `tower` layer is wrapped around `StorageBackend`. The time limit must not cut long streamed uploads and downloads; the defaults are verified while writing the code.
- Local disk only for a single node; with multiple nodes an S3-compatible store is required.
- Public buckets on a separate, cookieless domain; `nosniff`; SVG and HTML as `attachment`.
- Path checks (`../`, null byte, unicode normalization); `Cache-Control: no-store` on private objects; privileges are checked again on download via signed URL; signatures are HMAC-SHA256.
- The file processing pipeline and adapters are in the "Integrations and plugin system" section.

### WASM plugins

- **Events:** `before_signup`, `after_signup`, `before_insert:<table>`, `before_update:<table>`, custom endpoints (`/v1/fn/{name}`) and file processing steps.
- **Limits:** fuel per call, at most 16 MB of memory (can be raised in the manifest), time limit via epoch interruption.
- **Permission model:** only host functions allowed in the manifest: `qala.query()` (with the caller's `Ctx` and RLS), `qala.fetch()` (only to allowed domains and through the `qala-egress` SSRF protection), `qala.log()`.
- **`qala.query()` does not accept raw SQL** (decision): it takes the Data API query language and body; `qala-query` parses it, names are turned into `Ident` from the schema cache and parameterized SQL is generated. Function calls go only through the `/v1/rpc` allowlist and its rules. No host function takes SQL text: inside a `ScopedTx`, even a single read-only statement can escalate to the `service` role with `set_config('role', ...)`.
- wasmtime pooling allocator and precompiled modules; with the `hooks` feature off, wasmtime does not enter the binary.

#### Sandbox hardening (decision: deny-by-default)

- **No WASI is linked to core plugins.** The `Linker` starts empty; only host functions allowed in the manifest are added with `func_wrap`. There is no access to the file system, environment variables, arguments, stdio or sockets. A module that requests an undefined import is not loaded. This is why the Hook SDK targets `wasm32-unknown-unknown`.
- **If WASI is needed** (the Y26 component path): the context is built with an empty `WasiCtxBuilder::new()`; `inherit_*`, `preopened_dir`, `env` / `args`, TCP / UDP and name resolution are not enabled. Enabling any of them requires a separate design decision and a manifest permission.
- **Limits are required for every `Store`:** fuel, epoch time and memory. Values come from the manifest and cannot exceed the server's upper bound.
- **Unused features are off:** SIMD and relaxed SIMD. Reference types **stay on**: Rust 1.82 and later emit them by default on wasm targets; turning them off could break plugins built with that compiler.

```rust
let mut config = Config::new();
config.consume_fuel(true);
config.epoch_interruption(true);                  // a separate task calls engine.increment_epoch()
config.wasm_simd(false);
config.wasm_relaxed_simd(false);

// On every call:
// limits = StoreLimitsBuilder::new().memory_size(max_memory).memories(1).instances(1)
//              .trap_on_grow_failure(true).build();
store.limiter(|s| &mut s.limits);
store.set_fuel(max_fuel)?;                        // 0 if not set: immediate trap
store.set_epoch_deadline(deadline_ticks);         // immediate trap if not set
```

In addition to these settings the sandbox relies on version pinning (D5): fuel and epoch do not stop escapes caused by compiler bugs. Process isolation for untrusted multi-tenant deployments is in Y27.

### `qala` Postgres extension (pgrx, optional)

- **Fast RLS helpers:** `auth.uid()` and `auth.claims()` parse the claim JSON once per transaction.
- **Security audit from SQL:** `SELECT * FROM qala.lint();` runs the same rules as the console (FORCE RLS, WITH CHECK, security\_invoker, column privileges).
- **Closing an accepted risk (after v0.2):** the `request.jwt.claims` setting can be changed with SQL. The extension can close this risk by verifying claims signed by Qala; without the extension this is only possible with a slower SQL function.
- **Rate limiting from inside SQL (Phase 6):** `qala.check_rate(key, rate, burst)`.
- **Fallback:** if the extension cannot be installed (most managed Postgres), pure SQL functions with the same names are installed; the behaviour is the same, only slower.

### Qala Console, SDK and CLI

- The management UI is a separate application (Qala Console) and connects to Qala only through the Management API; details are in the "Settings and the Management API" section. The SQL console is read-only and runs over the separate `p_<id>_sql` connection ("Free SQL path"); dangerous commands are disabled, every query goes to the audit log.
- `COPY ... PROGRAM`, `dblink` and untrusted PL languages are disabled in the SQL console.
- Console contents: projects, table editor, users, policy builder, column privileges, all settings, API keys, inbox, the `qala doctor` report. Languages: Turkish, Azerbaijani, English.
- API types live in `qala-types`; `ts-rs` generates TypeScript types for the SDK and the console. The SDK handles token refresh, the realtime ticket and resync itself.
- CLI: `qala serve`, `qala migrate`, `qala project create`, `qala keys create`, `qala admin create`, `qala settings pull / diff / push`, `qala gen types`, `qala doctor`.

## Bot protection and public forms

Sessionless write endpoints such as a contact form have layered bot protection; by default it does not depend on a third-party service. The same protection is used for signup, password reset, magic links and writes to public tables. Crates: `qala-abuse` and `qala-forms`.

### Forms module

- **Form definition in the console:** fields and validation rules, target (`qala.form_submissions` or the user's table), notification (email, webhook), allowed origins.
- **Endpoints:** `GET /v1/forms/{form}/challenge` (signed token + PoW task), `POST /v1/forms/{form}` (submission).
- **Connecting a site:** `qala.forms.submit('contact', { name, email, message })` or the `qala-forms.js` script for plain HTML forms without the SDK.
- **Storage and notification:** partitioned table, 90 days; inbox and spam box in the console; notifications through the outbox, with `Reply-To` and subject sanitized against header injection.

### Layered bot protection

| Layer | How it works | What it stops |
| --- | --- | --- |
| 1. Signed form token | HMAC-signed {form, time, nonce}; submissions faster than 3 s are rejected, tokens older than 2 hours are invalid, the nonce is single use | Simple scripts, replayed submissions |
| 2. Honeypot field | If the invisible field is filled, the submission goes to the spam box | Bots that fill everything blindly |
| 3. Proof-of-work (ALTCHA compatible) | The browser solves a SHA-256 task in a Web Worker; difficulty grows with the risk score; no cookies and no third party | Makes bulk submission expensive |
| 4. Rate limit | GCRA (`governor`) per IP, form and email | Flood attacks |
| 5. Content checks | Link count limit, blocked words, disposable email domains, hash of repeated content | Spam content |
| 6. Optional CAPTCHA | `CaptchaVerifier` trait: Cloudflare Turnstile, hCaptcha, reCAPTCHA adapters; verification through `qala-egress` | Extra proof for high-risk traffic |

- **Risk score:** signals are combined into a decision: accept, harder PoW, CAPTCHA, spam box or reject. A suspicious submission is not deleted; it waits in the spam box.
- **Default:** layers 1-5 on, CAPTCHA off; no data goes to a third party. Submissions without JavaScript are accepted with a stricter limit and land in the spam box. IPs are hashed with a daily salt.

### Rust-specific implementation

- The `ChallengeToken` type can only be constructed by the verifier; handlers of protected endpoints take `Verified<ChallengeToken>` as a parameter. Public write endpoints are registered only through the `public_write()` router helper; this helper accepts only handlers that take this parameter, so passing an unprotected handler does not compile.
- HMAC and PoW comparisons are constant time (the `subtle` crate); PoW verification is a single hash with `sha2`, costing the server on the order of microseconds.
- User-specific spam rules can be written as a WASM plugin (new plugin type: `abuse-check`); the plugin only returns a risk score, the core makes the decision.

### Other places that use the same protection

- **Signup, password reset, magic link, anonymous sign-in:** signed token + PoW + rate limit + disposable email check; at most 3 verification / reset emails per hour to the same address.
- **Account enumeration:** signup and reset responses are the same whether or not the user exists.
- **Credential stuffing:** IP + email rate limit; optional breached password check (Have I Been Pwned k-anonymity; off by default).
- **Writes to public tables and file uploads:** a "bot protection required" flag on the table or bucket; the request needs a valid challenge token.
- **"Abuse" screen in the console:** blocked requests, spam rate, per-layer statistics.

## Additional features (v2.1)

Eleven features added after the competitor research. The first five go into v0.1; the others are the scope of v0.2. Their distribution across phases is in the table in the Roadmap section.

### 1. Passwordless sign-in with passkeys (WebAuthn)

- Passkey registration and sign-in; sign-in without entering a username (discoverable credential). A password is optional: an account can also be created with a passkey only.
- Because passkeys are phishing resistant, they also count as MFA.
- Table `auth.webauthn_credentials`: credential id, public key, signature counter, transports, AAGUID, user-given name, last use.
- The RP ID is the project's domain; multiple origins are supported through an allowlist.
- Account recovery: email verification + prompting to add a second passkey; listing and revoking a user's passkeys in the console.
- The SDK supports conditional UI (`autocomplete="username webauthn"`), Phase 4.
- Library: webauthn-rs (MPL-2.0, allowed in `deny.toml`).

### 2. Native sign-in with Apple and Google

- The mobile app sends the identity token it got from the on-device Apple / Google sign-in: `POST /v1/auth/token?grant_type=id_token` (provider, token, nonce). No browser redirect.
- The server verifies the token with the provider's JWKS: signature, `iss`, `aud` (the app's client id), `exp`, `nonce`.
- Apple provides the email only on the first sign-in; it is stored at that moment. "Hide my email" relay addresses are supported.
- The account linking rule is the same as OAuth: only with a verified email.

### 3. Scheduled jobs (cron) and queues

- **Cron:** `qala.cron_jobs` (name, cron expression, time zone, target, on / off) and the partitioned `qala.job_runs` (14 days). The target can be an SQL function, a webhook or a WASM plugin. The shortest interval is 1 minute.
- **The scheduler lives inside Qala:** with a leader lock it runs once across multiple nodes. Since it does not need pg\_cron, it also works on managed Postgres that does not allow installing extensions.
- **Queues:** `send`, `read` (with a visibility timeout), `delete`, `archive`; `FOR UPDATE SKIP LOCKED`, retry count, dead-letter. Access through RLS. SDK: `qala.queue('emails').send({...})`. If pgmq is installed, it can be used as an optional adapter.
- The infrastructure is the Phase 0 outbox and worker crate (`qala-jobs`) exposed to users; no new engine is written.
- Job list, recent runs, error logs and a "run now" button in the console.

### 4. MCP server for AI agents

- A `/mcp` endpoint embedded in the binary (Streamable HTTP). Tools such as Claude and Cursor can connect to a project and design schemas.
- **Read tools (default):** table and column lists, reading policies, read-only SQL over the separate `p_<id>_sql` connection (5 s limit; "Free SQL path"), the `qala doctor` report, log search, documentation search.
- **Write tools (separate scope):** applying migrations, exposing tables, creating policies. Off by default on production projects; when on, every write requires approval in the console.
- **Identity:** a per-project, scoped (`mcp:read` / `mcp:write`) and short-lived management token; every call is written to the audit log.
- **Against prompt injection:** table contents are marked as "data" in tool output; the number of rows and the output size are limited.

### 5. Scheduled backups and self-update

- **`qala backup`:** per project `pg_dump` (custom format) + storage manifest, compressed with zstd, encrypted with age, written to an S3-compatible store or disk. Scheduling comes from the cron module; the default rotation is 7 daily + 4 weekly + 12 monthly. Restore with `qala restore`.
- Enough for small deployments; for large deployments the PITR recommendation still stands.
- **`qala update`:** downloads the new version, verifies its signature, takes a backup first, checks migration compatibility, then restarts. The previous binary is kept for rollback. Disabled in Docker deployments (the image is updated instead).

### 6. Messaging: email, SMS, push

- `Messenger` adapters: email (SMTP + providers with an HTTP API), SMS (local providers in Azerbaijan and Turkey + global providers), push (FCM HTTP v1, APNs), optional WhatsApp Business.
- Topic and subscriber model; device token registration (`messaging.devices`); multilingual templates (tr, az, en); scheduled sending (cron); delivery status and retries (outbox).
- **Against SMS fraud (SMS pumping):** country allowlist, limits per number and IP, daily SMS quota per project, bot protection required.
- Number prefix / range blocklist in the console. The optional provider fraud signal is off by default (numbers go to a third party); on its own it is not a reason to reject, it is an input to the risk score.
- Link to auth: one-time codes via SMS and WhatsApp (sign-in or MFA).

### 7. Mobile app attestation

- `AttestationVerifier` adapters: Android Play Integrity, iOS App Attest / DeviceCheck. On the web, bot protection is used instead.
- Flow: the mobile SDK gets an attestation → `POST /v1/attest` → Qala issues a short-lived (1 hour) app token → requests carry this token.
- Project setting: first **monitor mode** (logs only), then **enforce mode** after the traffic has been reviewed. Debug tokens for development and CI.
- Play Integrity: the SDK supports standard requests and remediation dialog codes; the minimum Android API 23 is stated in the SDK documentation.
- It does not stop all abuse; it does not replace rate limiting and RLS, it is added on top of them.

### 8. Teams and organizations

- Tables: `auth.teams`, `auth.team_members` (role), `auth.invitations` (hashed token, email, expiry).
- Roles: owner, admin, member, viewer + project-specific roles. The last owner cannot be removed; ownership can be transferred.
- Membership is not put into the JWT (the token would bloat and go stale). Instead there are policy helpers: `auth.is_member(team_id)`, `auth.has_role(team_id, 'admin')`; marked `STABLE` and wrapped so they run once per query.
- Ready-made policy template: "team members read, admins write". Invitation emails go through the messaging module.

### 9. Encrypted columns

- A column is marked "encrypted" in the console (for example an ID number or phone number). The value is encrypted with AES-256-GCM using the project data key and stored as `bytea`; the data key is wrapped with the master key.
- The API returns the decrypted value only to an authorized role. Even if a database dump leaks, these columns cannot be read.
- An optional "blind index" column (HMAC) for equality search. Sorting and range queries are not supported; this limit is stated clearly in the console.
- Each encrypted value carries a version / algorithm byte and a key id; changing the algorithm later is possible, but for now there is no second algorithm.
- With random-nonce AES-GCM, the number of encryptions per key is limited (NIST SP 800-38D: 2³²); a counter is kept and the key is rotated before the limit is approached.
- Key rotation: new data key + a background re-encryption job. Per-user key deletion (crypto-shredding) for KVKK will later be built on this infrastructure.

### 10. Firewall rules

- Per-project IP / CIDR allow and block lists; the first check, before rate limiting, running in memory.
- Optional DB-IP Lite database (CC BY 4.0) for country-based rules.
- The DB-IP Lite `.mmdb` file is read with the `maxminddb` crate; attribution (CC BY 4.0) is shown, and the file is updated monthly by `qala-housekeeping` (downloaded through `qala-egress`). The CIDR and prefix tree crate is chosen while writing the code.
- Ready-made templates: "admin console only from the office IP", "signup only from selected countries", "block this IP range".

### 11. Developer experience

- **OpenAPI 3.1:** `/v1/openapi.json` generated automatically from the schema; an API explorer in the console.
- **`qala db pull / diff / push`:** pulls the schema into SQL migration files, produces a diff, asks for confirmation on destructive changes.
- **Preview copy (branch):** `qala project branch`; schema only or schema + data; deleted automatically when it expires.
- **Import:** `qala import supabase | pocketbase`. Users' bcrypt hashes are preserved and rehashed with Argon2id on first sign-in; tables and storage are migrated.

### Implementation in Rust

| # | Feature | Implementation in Rust |
| --- | --- | --- |
| 1 | Passkey (WebAuthn) | webauthn-rs (MPL-2.0, allowed in `deny.toml`); registration and verification state is typed (`PasskeyRegistration` / `PasskeyAuthentication`) |
| 2 | Native Apple / Google sign-in | Provider JWKS in an `ArcSwap` cache; `VerifiedIdToken` comes only out of the verifier |
| 3 | Cron and queues | `qala-cron` on top of `qala-jobs`; the scheduler is a tokio task, on a single node via the leader lock |
| 4 | MCP server | The official Rust MCP SDK; the SQL tool runs with `SandboxTx` on the `p_<id>_sql` connection |
| 5 | Backup and update | age crate (MIT / Apache-2.0); `update` disabled in Docker deployments |
| 6 | Messaging | `Messenger` trait, adapters as separate features (`sms`, `push`) |
| 7 | Mobile attestation | `AttestationVerifier` trait; optional `AttestedApp` inside `Ctx` |
| 8 | Teams | Roles as the `TeamRole` enum; if the pgrx extension is installed, the membership check is cached per transaction |
| 9 | Encrypted columns | aes-gcm crate (RustCrypto); the value is carried as the `Encrypted<T>` type, decryption only possible with a role holding `DecryptCapability`; accidentally serializing plaintext does not compile |
| 10 | Firewall | In-memory prefix tree; the first `tower::Layer` |
| 11 | Developer experience | The OpenAPI schema is generated from `qala-types` types; the password verifier accepts bcrypt only for reading |

## Settings and the Management API (v2.2)

Every behaviour in Qala is a setting, and all of them are changed through **Qala Console**, a separate UI that connects to Qala. The Qala binary contains no UI; it only serves an API.

### Architecture

- **Management API (`/admin/v1/...`):** everything the console does is an API call. The CLI, the MCP server and, later, a Terraform provider use the same API; the console has no special back door.
- **Qala Console:** a separate Svelte application. It is hosted as static files anywhere, on a different domain from Qala. A single console can manage multiple Qala servers.
- **Identity:** an admin session (Argon2id + required MFA, passkey recommended) or a scoped management token (area × read / write, per project, time-limited). The console's origin is on an allowlist in the server settings; the cookie has the `__Host-` prefix and is CSRF-protected.
- **Management roles:** server owner, project admin, project developer (reads settings, changes the schema), read-only. Every settings area can be locked per role.

### Settings model

- **Typed registry:** every setting is defined once in code: key (`auth.password.min_length`), type, default, allowed range, scope, how it applies (immediately / restart), security class, description (tr / az / en).
- **Console forms are automatic:** `GET /admin/v1/settings/schema` returns the registry as JSON Schema; the console generates its forms from it. Adding a new setting to the server requires no console change.
- **Scope hierarchy:** server → project → resource (table, bucket, form, endpoint). A lower scope overrides the upper one; the console shows where each value comes from.
- **Storage:** `settings` (scope, key, value, version) and `settings_history` (who, when, old and new value, reason) in the meta database.
- **Change flow:** validation → version check (`If-Match`; two admins do not overwrite each other's changes) → write → NOTIFY → all nodes refresh their in-memory snapshot → audit. Most settings take effect immediately without a restart.
- **Preview and rollback:** the effect is shown before saving; every setting can be reverted to a past version in one step.
- **Settings as code:** YAML via `qala settings pull / diff / push`; copying from a development environment to production.
- **Secret values** (SMTP password, OAuth secret, S3 key): write-only, stored with envelope encryption; the console shows only "set" and the last 4 characters.
- **Bootstrap settings** (database address, master key, port): needed before the database, so they are read only from environment variables or a file; they appear read-only in the console.

### Implementation in Rust

Settings are defined with typed structs, not string keys. JSON Schema, bounds and security floors are generated from the same definition; console forms are built automatically from the output of `GET /admin/v1/settings/schema`.

```rust
#[derive(Settings, Serialize, Deserialize, JsonSchema)]   // JSON Schema via schemars (MIT)
pub struct PasswordSettings {
    #[setting(default = 15, range = 8..=64, floor = 15, floor_with_mfa = 8, scope = "project")]
    pub min_length: u8,
    #[setting(default = 128, range = 64..=1024, floor_min = 64)]
    pub max_length: u16,
    #[setting(default = false, unsafe_if = true)]          // enabling it breaches a security floor
    pub require_char_classes: bool,
}

// Reads are lock-free: modules get typed values through ArcSwap<Settings>.
let min = settings.load().project(pid).password.min_length;
```

- Since there are no string keys at the call sites, a misspelled setting name does not compile.
- Breaching a security floor goes through a separate type: `UnsafeOverride` can only be constructed with an admin session re-authenticated with MFA and a written reason.
- If a setting is renamed without a migration, the settings test suite fails.

### Security floors

All settings can be changed. Settings that lower security have a floor value; going below the floor is possible but takes a deliberate step: re-authentication with MFA and a written reason. Afterwards a persistent red warning appears in the console, `qala doctor` reports WARN, the change is written to the audit log and an email goes to the server owner.

| Setting | Default | Security floor |
| --- | --- | --- |
| Minimum password length | 15 | 15; 8 if MFA is required |
| Maximum password length | 128 | At least 64 |
| Character class requirement | Off | Enabling it breaches the floor (contrary to NIST) |
| MFA on admin accounts | Required | Disabling it breaches the floor |
| Access token lifetime | 15 min | At most 60 min |
| Refresh grace window | 30 s | At most 60 s |
| Argon2id memory parameter | 19 MiB | At least 19 MiB |
| Consecutive failed attempt lock | 100 | At most 100 (NIST upper bound) |
| Bot protection on public forms | Layers 1-5 on | At least signed token + rate limit |
| `statement_timeout` | 8 s | At most 60 s |
| Audit retention | 90 days | At least 30 days |

### Rules that are not settings (architectural invariants)

These are not values but the structure of the code. If they could be turned off with a setting, the design's security claim would be void; that is why they do not appear in the console:

- database access only through a single gate (`ScopedTx`);
- `FORCE ROW LEVEL SECURITY` on exposed tables;
- parameterized SQL only;
- the `role` claim is never accepted from the client;
- passwords and tokens are stored only as hashes;
- project-prefixed roles and `REVOKE CONNECT FROM PUBLIC`;
- HS256 (JWT with a shared secret) is not offered.

Since these rules are enforced with types, turning them off with a setting is not possible anyway.

### Settings catalog (summary)

| Area | Example settings |
| --- | --- |
| Auth | Signup on / off, required email verification, access and refresh lifetimes, grace window, anonymous sign-in, OAuth providers, passkey RP settings |
| JWT | Signing algorithm (EdDSA or ES256), key rotation period, **external JWT providers** (Clerk, Auth0, Keycloak, Firebase: JWKS URL, expected `iss` and `aud`, user id claim; these tokens are verified and bound to `auth.uid()`) |
| Password | Minimum / maximum length, blocklist additions, HIBP, lock threshold, Argon2 parameters, pepper |
| MFA | Requirement (everyone, admins, per role), allowed methods |
| Data API | Row, body and time limits, embed depth, `int8` format, unfiltered write confirmation |
| Rate limit | All rules (IP, project, key, user, endpoint), trusted proxy list |
| Bot protection | Layers, PoW difficulty, CAPTCHA provider, content rules |
| Realtime | Ticket lifetime, subscriber queue size, listen budget |
| Storage | Backends, quotas, bucket processing pipelines, signed URL lifetime |
| Connections | Global budget, per-project upper bound, idle close timeout |
| Retention periods | Audit, webhook deliveries, `change_log`, form submissions, `job_runs` |
| Other | Messaging, cron, backups, firewall, CORS, email templates, language |

## Integrations and plugin system

Every external capability, such as storage, compression, image processing, virus scanning or email, plugs in as an **adapter**. The core code knows no provider directly; it knows only traits.

### Three ways to connect

| Path | How it is added | What it suits | Security |
| --- | --- | --- | --- |
| Built-in adapter | Rust trait implementation, compiled behind a Cargo feature; selected by a setting in the console | Common needs such as S3, SMTP, zstd, image processing | The code is Qala itself, the fastest path |
| WASM plugin | `.wasm` file + `qala-plugin.toml` manifest; installed from the console or with `qala plugin add`, no recompilation | Custom transformations: watermarking, custom compression, content validation | Sandbox; only the capabilities allowed in the manifest |
| External worker | A separate process listening to the Postgres job queue, can be written in any language | Heavy jobs: video transcoding (ffmpeg), OCR, PDF generation | Separate process; accesses only its own job table |

### Adapter points

| Point (trait) | Ready-made implementations | Crate |
| --- | --- | --- |
| `StorageBackend` | Local disk, AWS S3, Cloudflare R2, MinIO, Google Cloud Storage, Azure Blob | object\_store |
| `Compressor` | zstd, brotli, gzip | zstd, brotli, flate2 |
| `FileProcessor` | Image resizing and WebP/AVIF conversion, EXIF stripping, thumbnails | image |
| `ContentInspector` | MIME detection (from file content), size and extension rules | infer |
| `VirusScanner` | ClamAV (`clamd` TCP protocol) | small built-in client |
| `Mailer` | SMTP, HTTP-based email APIs | lettre, reqwest |
| `RateStore` | Memory, Postgres, Valkey | governor, sqlx |
| `JobQueue` | Postgres (`FOR UPDATE SKIP LOCKED`) | sqlx |
| `TelemetryExporter` | Prometheus, OpenTelemetry | metrics, opentelemetry |

Each project can choose its own adapters: a blog project can keep its files on local disk, a shop project on R2.

### File processing pipeline (per bucket)

An ordered pipeline is defined for each bucket in the console. The pipeline works on a stream; the file is never fully buffered in memory.

1. **Inspection:** size limit, detection of the real MIME type from content, allowed types.
2. **Scanning (optional):** ClamAV; an infected file is rejected and written to the audit log.
3. **Transformation:** image resizing, format conversion, EXIF stripping or a WASM plugin.
4. **Compression:** only for compressible types (text, JSON, CSV, SVG). Already compressed types (JPEG, PNG, MP4, ZIP) are skipped.
5. **Write:** to the selected `StorageBackend`.
6. **Background jobs:** long jobs such as thumbnails or video transcoding are queued; the upload returns immediately, and a realtime event and webhook are sent when the job finishes.

Example bucket configuration:

```toml
[buckets.avatars]
backend   = "r2-main"
max_size  = "5MB"
allow     = ["image/jpeg", "image/png", "image/webp"]
pipeline  = ["scan:clamav", "image:strip-exif", "image:resize(1024)", "image:to-webp"]
variants  = { thumb = "image:resize(128)" }

[buckets.exports]
backend   = "local"
pipeline  = ["compress:zstd"]
```

### Delivery-side features

- **HTTP compression:** all API responses are compressed with the `tower-http` CompressionLayer in a format the client supports (zstd, br, gzip).
- **Files stored compressed:** sent as is with `Content-Encoding` if the client supports it, otherwise decompressed on the fly.
- **On-the-fly image variants:** `/v1/storage/render/{bucket}/{path}?preset=thumb`. Only defined presets are accepted (arbitrary sizes would open a DoS vector); the generated variant is written to the cache.
- **Bulk download:** a folder can be downloaded as a streamed ZIP without buffering it in memory.

Security notes: all outbound requests of adapters, webhooks and plugins go through the `qala-egress` client (private, loopback and link-local addresses are rejected, the DNS result is pinned, and every redirect is checked again). The local disk adapter can be used only in single-node deployments. Public buckets are served from a separate, cookieless domain apart from the API.

### Adapter contract in Rust

```rust
#[async_trait]
pub trait StorageBackend: Send + Sync {
    async fn put(&self, key: &ObjectKey, body: ByteStream, meta: &ObjectMeta) -> Result<PutResult, StorageError>;
    async fn get(&self, key: &ObjectKey, range: Option<ByteRange>) -> Result<ByteStream, StorageError>;
    async fn delete(&self, key: &ObjectKey) -> Result<(), StorageError>;
    async fn presign(&self, key: &ObjectKey, op: PresignOp, ttl: Duration) -> Result<Url, StorageError>;
}

#[async_trait]
pub trait FileProcessor: Send + Sync {
    fn id(&self) -> &'static str;                       // "image:resize"
    fn accepts(&self, mime: &Mime) -> bool;
    async fn process(&self, input: ByteStream, ctx: &ProcessCtx) -> Result<ProcessOutput, ProcessError>;
}
```

Adding a new provider = writing a small crate that implements one of these traits and registering it behind a feature. Not a single line changes in the core.

### WASM plugin manifest

```toml
# qala-plugin.toml
name        = "watermark"
version     = "0.1.0"
kind        = "file-processor"          # file-processor | hook | endpoint
accepts     = ["image/*"]

[permissions]
storage     = ["read:assets"]           # can only read the 'assets' bucket
net         = []                        # no network access
max_memory  = "32MB"
max_fuel    = 500_000_000
```

When a plugin is installed, the console shows its permissions to the user and asks for approval. A plugin that calls a capability not in its manifest gets an error.

## API endpoints

A project is addressed in two ways: by subdomain (`blog.api.example.com/v1/...`) or by path (`api.example.com/p/blog/v1/...`). HTTP requests send the `apikey` header and, if there is a session, `Authorization: Bearer <jwt>`. Since a WebSocket connection cannot carry headers, it uses a one-time ticket.

| Method | Path | Function |
| --- | --- | --- |
| POST | `/v1/auth/signup` | Signup |
| POST | `/v1/auth/token?grant_type=password` | Sign-in |
| POST | `/v1/auth/token?grant_type=refresh_token` | Token refresh (with a 30 s grace window) |
| POST | `/v1/auth/logout` | Close the session or all sessions (`tv` is incremented) |
| GET / PATCH | `/v1/auth/user` | Read / update the current user |
| POST | `/v1/auth/recover`, `/v1/auth/verify` | Password reset, email verification (last step is a POST) |
| GET | `/v1/auth/oauth/{provider}` | OAuth start and callback |
| GET | `/p/{id}/.well-known/jwks.json` | Per-project public keys |
| GET / POST / PATCH / DELETE | `/v1/rest/{table}` | Data CRUD (unfiltered PATCH / DELETE is rejected) |
| POST | `/v1/rpc/{function}` | Allowlisted Postgres functions |
| PUT / GET / DELETE | `/v1/storage/{bucket}/{path}` | File upload, download, delete |
| POST | `/v1/storage/sign/{bucket}/{path}` | Generate a signed URL |
| POST | `/v1/realtime/ticket` | WebSocket ticket valid for 30 s |
| GET (WS) | `/v1/realtime?ticket=...` | WebSocket connection |
| GET | `/v1/meta/capabilities` | The server's version and enabled features (for SDK compatibility) |
| — | `/admin/v1/...` | Management API: projects, settings, users (used by Qala Console, the CLI and MCP) |
| GET | `/health`, `/ready` | Liveness; readiness (meta reachable, migrations done) |
| GET | `/metrics` | Prometheus; only on the internal port or with a token |

The error format is the same everywhere: `{"error": {"code": "rate_limited", "message": "...", "request_id": "..."}}`.

## Security principles

Threat model: a project admin is privileged in their own database; they cannot access the server (host) or other projects. An end user accesses only the rows and columns the policies allow.

1. **Deny-by-default:** no access to tables, columns, functions and buckets that are not explicitly exposed. `ENABLE` + `FORCE ROW LEVEL SECURITY` is required on an exposed table.
2. **Single database gate (`ScopedTx`):** every query runs inside a transaction with its role and claims set. CI test: after each request, the connection has `current_user = p_<id>_login` and empty claims. The only exception is free SQL: the separate `p_<id>_sql` connection and `SandboxTx` ("Free SQL path").
3. **Project isolation:** project-prefixed roles, `REVOKE CONNECT FROM PUBLIC`, per-project `iss` / `aud` in the JWT. The database owner is the management role; user SQL does not run on the management connection.
4. **Parameterized SQL only:** identifiers are validated against the schema cache and quoted; values are always parameters.
5. **Key hygiene:** keys and refresh tokens are stored only as hashes. `sk_` keys are scoped (table, operation, IP), short-lived and instantly revocable. Rejecting `sk_` requests coming from a browser (`Origin` / `Sec-Fetch-Site`) is only a brake on accidental leaks, not a guarantee. Signing keys and role passwords are stored with envelope encryption; master key rotation is cheap, and a recovery procedure for losing it is written down.
6. **Resource limits:** global connection budget, per-project connection limit, `statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout`, row and body limits. These reduce impact; full resource isolation within the same cluster is not guaranteed.
7. **Outbound requests (SSRF):** outbound requests from webhooks, OAuth and plugins go through a single protected client: private, loopback and link-local addresses are rejected, the DNS result is pinned, every redirect is checked again, and there are time and size limits.
8. **Console:** separate origin, strict CSP, required admin MFA, read-only SQL console (`p_<id>_sql`).
9. **Accepted risks (written down explicitly):** (a) a 15 min revocation delay in external JWKS verification; (b) the `request.jwt.claims` setting can be changed with SQL, so RPC is limited to allowlisted functions that contain no dynamic SQL. If a hostile tenant model is needed, signed claims will be added after v0.2.
10. **Observability and logs:** email, token and query values are masked in logs; `request_id` is carried into SQL as `application_name`; `/metrics` is protected.
11. **Development / production mode:** with `QALA_ENV=production`, HTTPS, SMTP, a CORS list and `sslmode=verify-full` are required; if any is missing the server does not start and states why.

## Multi-tenancy and data model

v2 decision: a separate database per project (`p_<id>`), project-prefixed roles, provisioning through the outbox, a global connection budget.

What is guaranteed: one project's login role cannot connect to another project's database. What is not guaranteed: projects in the same cluster share CPU, disk, WAL and autovacuum; this risk is reduced with limits, not eliminated.

### Role model (example id = 42)

| Role | Attributes | Purpose |
| --- | --- | --- |
| `p_42_login` | LOGIN, NOINHERIT, CONNECTION LIMIT 10 | The project pool connects only with this role |
| `p_42_anon` / `p_42_user` | NOLOGIN | `pk_` key / valid JWT |
| `p_42_service` | NOLOGIN, BYPASSRLS (policy-based in the managed profile) | Scoped `sk_` key |
| `p_42_sql` | LOGIN, NOINHERIT, CONNECTION LIMIT 2; **not a member of any role** | Free SQL only: the SQL console and the MCP SQL tool |
| `p_42_owner` | NOLOGIN | Owner of user objects (`public` and the user's schemas); granted only to `p_42_migrator`. Not the owner of the database |
| `p_42_migrator` | LOGIN only during a migration, NOINHERIT, CONNECTION LIMIT 1; its only membership is `p_42_owner` | User migrations ("User migrations") |
| `p_42_system` | NOLOGIN; no cluster privileges, never granted to any login role | Owner of the `auth`, `storage` and `qala` schemas and the `SECURITY DEFINER` functions in them |

`CONNECTION LIMIT` goes on login roles. A limit on `NOLOGIN` roles has no effect, because a connection is always opened with a login role.

### Provisioning SQL

```sql
-- cluster level (Qala management connection: not a superuser; CREATEROLE + CREATEDB + BYPASSRLS)
-- once at cluster setup, as superuser:  GRANT pg_signal_backend TO <management role>;
CREATE ROLE p_42_login    LOGIN   NOINHERIT CONNECTION LIMIT 10 PASSWORD :'pw';
CREATE ROLE p_42_sql      LOGIN   NOINHERIT CONNECTION LIMIT 2  PASSWORD :'sql_pw';  -- no memberships granted
CREATE ROLE p_42_migrator NOLOGIN NOINHERIT CONNECTION LIMIT 1;                      -- LOGIN only during a migration
CREATE ROLE p_42_system   NOLOGIN;
CREATE ROLE p_42_owner    NOLOGIN;
CREATE ROLE p_42_anon     NOLOGIN;
CREATE ROLE p_42_user     NOLOGIN;
CREATE ROLE p_42_service  NOLOGIN BYPASSRLS;
GRANT p_42_anon, p_42_user, p_42_service TO p_42_login;
GRANT p_42_owner TO p_42_migrator WITH INHERIT FALSE, SET TRUE;
GRANT p_42_owner, p_42_system TO CURRENT_USER WITH INHERIT TRUE, SET TRUE;

-- the database owner is the management role
CREATE DATABASE p_42 TEMPLATE template0 ENCODING 'UTF8';
REVOKE CONNECT, TEMP ON DATABASE p_42 FROM PUBLIC;
GRANT  CONNECT ON DATABASE p_42 TO p_42_login, p_42_sql, p_42_migrator;
GRANT  CREATE  ON DATABASE p_42 TO p_42_owner;        -- user schemas and trusted extensions

-- inside p_42
\c p_42
ALTER SCHEMA public OWNER TO p_42_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
-- no IN SCHEMA: a per-schema REVOKE does not remove the global PUBLIC EXECUTE default
ALTER DEFAULT PRIVILEGES FOR ROLE p_42_owner  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE p_42_system REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE SCHEMA auth    AUTHORIZATION p_42_system;
CREATE SCHEMA storage AUTHORIZATION p_42_system;
CREATE SCHEMA qala    AUTHORIZATION p_42_system;
GRANT USAGE ON SCHEMA auth TO p_42_owner, p_42_anon, p_42_user, p_42_service;

-- fail-closed helper: returns NULL if there is no claim, the policy denies
SET ROLE p_42_system;
CREATE FUNCTION auth.uid() RETURNS uuid
LANGUAGE sql STABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
  SELECT (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid  -- '' (anon/service) → NULL
$$;
GRANT EXECUTE ON FUNCTION auth.uid() TO p_42_owner, p_42_anon, p_42_user, p_42_service;
RESET ROLE;

-- the tenant migration that creates auth.users also grants:
--   GRANT REFERENCES (id) ON auth.users TO p_42_owner;
```

Role passwords are stored in the meta database with envelope encryption (a data key per project, wrapped with the master key).

### Free SQL path (decision)

Free SQL is **not run** on a pool connection restricted with `SET ROLE`. PostgreSQL checks `SET ROLE` permission not against the current role but [against the role that opened the session](https://www.postgresql.org/docs/current/sql-set-role.html): on a connection opened as `p_42_login`, even after switching to `anon`, one can escalate to the `BYPASSRLS` role with `RESET ROLE` or `set_config('role', 'p_42_service', true)`.

- **Separate connection:** opened as `p_42_sql`, used through the separate `SandboxTx` type in `qala-db`, takes a permit from the global connection budget and is closed after use.
- **Limits:** a single statement (extended protocol), `BEGIN READ ONLY`, always `ROLLBACK`, `statement_timeout` 5 s plus a separate client-side time limit, row and output size limits.
- **Privileges:** by default it cannot access any table. For reads, `SELECT` privilege per table / column and a role-specific policy are granted separately. `EXECUTE` is not granted on `SECURITY DEFINER` functions.
- **Claims are not trusted:** in this role `request.jwt.claims` can still be changed. Policy templates name roles explicitly (such as `TO p_<id>_user`) and do not use `PUBLIC`; the linter treats any case that gives `p_<id>_sql` access through a claim-based policy as critical.
- **Result:** the SQL console is read-only; schema and data changes are made from the console's other screens (Management API) or through migrations.
- In the managed profile the role is part of the pre-created role pool; it is deleted together with the other roles when the project is deleted.

### User migrations (decision)

Every DDL / DML that comes from the user or touches user objects runs through this path: `qala db push`, the console's table editor and policy builder, the MCP write tools, Y33 `--apply`, and objects Qala adds to user tables (realtime trigger, search and embedding columns, indexes). **It is not run with `SET ROLE p_42_owner` on the management connection:** the SQL could return to the role with `CREATEROLE` + `CREATEDB` via `RESET ROLE`.

1. An advisory lock is taken in `qala_meta` with the project id ("Migration lock"); only one migration runs per project.
2. The management connection runs `ALTER ROLE p_42_migrator RESET ALL`, then makes the role `LOGIN` with a one-time random password and a short `VALID UNTIL`.
3. A separate connection is opened as `p_42_migrator`, `SET ROLE p_42_owner` is executed and the SQL runs. `RESET ROLE` only returns to the unprivileged migrator role.
4. The connection is closed and the role is set to `NOLOGIN`. The role can change its own password; `NOLOGIN` closes that path too. After a crash, the reconciler closes a role left open and terminates its remaining session with `pg_terminate_backend`; `NOLOGIN` does not close an open session.

- **Migration lock:** the lock is **not taken** in the project database. Advisory locks are per database; inside `p_<id>`, user roles could take the same key and block migrations. The lock is taken at session level on the `qala_meta` connection and held until the work finishes, and the system runner and user migrations use the same key. `PUBLIC CONNECT` is revoked on `qala_meta`.
- **Safety net:** the linter runs before commit; on a critical finding the migration is rolled back. In addition, the schema cache does not serve an exposed table without `FORCE ROW LEVEL SECURITY` (fail-closed); so even SQL that ends the transaction itself cannot expose the table.
- **Backfill:** under `FORCE` the table owner sees no rows. A data-changing migration adds and removes a temporary policy within the same transaction; the owner is never given a permanent policy.
- **Management connection rule:** it does not run user SQL or user functions, does not perform DDL / DML on user objects, and does not change rows referenced by user tables (cascades fire user triggers). It runs with `search_path = pg_catalog` and schema-qualified names.
- **Managed profile:** without `CREATEROLE` the role cannot be toggled. The migrator stays `LOGIN`, its password is stored with envelope encryption, and the PostgreSQL port must be closed to users; `qala doctor` reports FALLBACK.

### Meta database (`qala_meta`)

| Table | Contents |
| --- | --- |
| `admins` | Console administrators (Argon2id hash, required MFA) |
| `projects` | id, slug, `db_name = p_<id>`, status (`provisioning`, `warming`, `active`, `deleting`, `deleted`), `schema_version` |
| `api_keys` | project, type (`pk` / `sk`), scope (table, operation, IP), prefix, SHA-256 hash, last use |
| `project_settings` | JSONB settings + version number (the in-memory snapshot is refreshed by this version) |
| `signing_keys` | Ed25519 keys per project, by `kid`, envelope-encrypted |
| `pending_ops` | Outbox: project creation/deletion, webhook, email, blob cleanup jobs |
| `usage_daily` | Daily counters; aggregated in memory and written incrementally every 5 s |

### Each project database

| Schema | Contents |
| --- | --- |
| `auth` | `users` (email `citext` + unique), `identities`, `sessions`, `refresh_tokens`, `one_time_tokens`, `mfa_factors` |
| `storage` | `buckets`, `objects`, `quotas` |
| `qala` | `exposed_tables`, `exposed_columns`, `change_log` (partitioned), `audit_log` (partitioned), `webhook_deliveries`, `schema_version` |
| `public` | The user's own tables |

### Pool and budget in Rust

| Topic | Implementation |
| --- | --- |
| Global budget | `tokio::sync::Semaphore`; `global_budget = max_connections − reserved − meta − listen_budget − workers`. The permit is carried inside `ScopedTx` and returned on drop |
| Admission limit | If a permit cannot be obtained within 250 ms, `503 + Retry-After` |
| Pool registry | `DashMap<ProjectId, Arc<TenantPool>>`; lazy open on the first request (`OnceCell`), closed after 5 min idle |
| Open connection ceiling | The budget counts only concurrent transactions; idle connections stay for 60 s. The number of pools in the registry is limited by `max_pools` (recommended: budget / `max_connections_per_pool`): when the ceiling is full, a new project closes the oldest idle pool, and if there is no idle pool, `503 + Retry-After` |
| LISTEN | Separate semaphore (`listen_budget`), refcount per project |
| Deletion | `deleting` status → pools are closed on all nodes → `DROP DATABASE ... WITH (FORCE)` (needs `pg_signal_backend` if an open session remains) → roles → blob cleanup (outbox steps) |
| Ceiling | An estimated few hundred projects per cluster; beyond that, cross-cluster placement after v0.2 |

### Tenant migration runner

- The tenant is compared with `schema_version` in meta; missing migrations are applied in the background, and the project is `warming` meanwhile (`503 + Retry-After`).
- This runner only updates Qala's system schemas (management connection, `SET ROLE p_<id>_system`). User migrations are a separate path ("User migrations").
- An advisory lock per project in `qala_meta` ("Migration lock"), `lock_timeout` + retries, expand/contract and N-1 compatibility, `CREATE INDEX CONCURRENTLY` outside a transaction, a reserved name collision check. No inline migration on the first request; a half-finished invalid index is detected and rebuilt.

## Quality: tests, fuzzing, license audit

No pull request is merged without passing the checks below. Added in v2: the RLS test matrix, connection hygiene, crash injection, version compatibility and the Postgres version matrix.

| Check | Tool | What it catches |
| --- | --- | --- |
| Format and lint | `cargo fmt --check`, `cargo clippy -D warnings` | Style and common error patterns |
| Unsafe ban | `#![forbid(unsafe_code)]` (except the pgrx crate) | Code that breaks memory safety |
| Unit + property tests | `cargo test`, proptest | The parser and SQL builder producing parameterized SQL for every input |
| Fuzzing | cargo-fuzz (`qala-query`, JWT, cookies) | Panics, infinite loops, unexpected acceptance |
| RLS test matrix | Generated tests: template × operation × actor (anon, A, B, service) × object (table, view, partition, function) × filter | User A cannot reach B's data by any path; view / partition / definer escapes |
| Connection hygiene | Integration test | After each request `current_user = p_<id>_login`, empty claims; connecting to `p_B` as `p_A_login` is rejected |
| Free SQL escape | Integration test | On the `p_<id>_sql` connection, `RESET ROLE`, `SET ROLE`, `set_config('role', ...)` and write attempts gain no privileges |
| Migration escape | Integration test | On the migrator connection, even after `RESET ROLE`, creating roles / databases, `ALTER DATABASE`, accessing system schemas and switching to another role are rejected; after the work the role cannot connect |
| Deletion and migration lock | Integration test | The database can be deleted while a project session is open; a leftover migrator session is terminated; a user lock inside `p_<id>` does not block migrations |
| Plugin query | Integration test + RLS matrix | `qala.query()` does not accept SQL text; a plugin cannot exceed the caller's privileges |
| Connection drops and latency | Integration test: terminating connections, injecting network latency | Rollback and retry errors (the product has no `chaos` command) |
| Crash injection | Provisioning and upload processes are killed at a random point 100 times | No orphan databases or blobs left behind |
| Postgres matrix | PG 19 with testcontainers; self-managed and managed profiles | Version and privilege differences |
| Version compatibility | N-1 binary + N schema | Breakage during a rolling deploy |
| Load tests | 100 parallel sign-ins, 2 parallel refreshes, 1,000 realtime subscribers, a slow WS client | RAM ceiling, unexplained logouts, fan-out cost, memory bloat |
| Query cache | `cargo sqlx prepare --check` | The `.sqlx/` cache being up to date with the schema |
| License and security | `cargo deny check` (`deny.toml`) | Disallowed licenses, crate versions with known vulnerabilities |
| Type compatibility | Diff of ts-rs output against the SDK | Type drift between the server and the SDK |
| Performance | criterion benchmarks | Regressions in the parser, rate limiter and JWT verification |

`deny.toml` currently allows the MIT, MIT-0, Apache-2.0 (including the LLVM exception), BSD-2/3, ISC, Unicode-3.0, Zlib and CDLA-Permissive-2.0 licenses; MPL-2.0 joins the list when webauthn-rs is added (Phase 4). Releases are signed and an SBOM is produced.

## Durable mechanisms and operations

The same problems (double writes, hot rows, bloating tables, multiple nodes) recur in many places in the architecture. A single mechanism is written for each and used everywhere.

| Mechanism | Problem it solves | Where it is used | Crate |
| --- | --- | --- | --- |
| Outbox + worker + reconciler (`pending_ops`, `FOR UPDATE SKIP LOCKED`, lease, dead-letter) | No shared transaction between meta, tenant and the file store | Project creation / deletion, webhook, email, blob cleanup, quota correction | `qala-jobs` |
| Deterministic names (`p_<id>`) + idempotent steps | Re-running after a crash | Provisioning, migration | `qala-tenant` |
| Leader lock (`pg_try_advisory_lock`) | Running a scheduled job only once across multiple nodes | Retention, GC, reconciliation | `qala-jobs` |
| Partition + `DETACH` / `DROP` | Cleanup with `DELETE` causes bloat and vacuum debt | `audit_log` 90 d, `webhook_deliveries` 14 d, `change_log` 2 d, `one_time_tokens` 1 d, `refresh_tokens` lifetime + 7 d | `qala-housekeeping` |
| In-memory snapshot + version number | Going to the meta database on every request | API keys, settings, signing keys (if meta is temporarily unreachable, service continues with the last valid settings) | `qala-db` (`ArcSwap`) |
| In-memory aggregation + incremental batched writes (5 s) | Hot rows and lock queues | `usage_daily`, request counter | `qala-server` |
| Not writing request logs to Postgres | The log table consuming disk | Request logs to stdout (Loki etc.), only security events to `audit_log` | `qala-server` |

### `qala doctor` and deployment profiles

Managed PostgreSQL services (RDS, Cloud SQL, Azure) do not grant some privileges. Qala runs with two profiles and, instead of silently breaking when a privilege is missing, switches to a documented fallback path.

| Capability | Self-managed | Fallback in the managed profile |
| --- | --- | --- |
| Event trigger | Available | The schema cache is refreshed by polling the version counter |
| `BYPASSRLS` | Available | Explicit policies for `p_<id>_service` |
| `pg_signal_backend` | Available | Not verified whether it can be granted; if it cannot, deletion and migrator cleanup wait until all pools are closed and sessions end, then retry |
| `CREATE ROLE` / `CREATE DATABASE` | Available | A pre-created pool of roles and databases |
| Extensions | Everything installed | The subset the provider allows |

`qala doctor` checks these and overall health; for each item it reports `OK / WARN / FALLBACK / FAIL` and machine-readable JSON output:

- **Privileges and extensions:** the table above; allowed extensions via `pg_available_extensions`. Those that can be enabled with one click from the console: `pg_trgm`, `citext`, `pgcrypto`, `uuid-ossp` and, if installed on the server, `vector` (pgvector).
- **Capacity:** `max_connections`, the computed global budget, `listen_budget`, number of project databases.
- **Cluster health:** the oldest `age(datfrozenxid)` values (wraparound risk), NOTIFY queue fill ratio, idle replication slots, collation version mismatches, free disk space, long-running transactions.
- **Reconciliation:** differences between meta ↔ `pg_database` ↔ the file store; number of dead-letter jobs.
- If the pgrx extension is installed, some of the checks also run from SQL via `qala.lint()`.
- **Cluster connect privilege:** WARN if `PUBLIC CONNECT` is open on the `postgres`, `template1` and `qala_meta` databases; by default project roles can connect to these databases. `REVOKE CONNECT ... FROM PUBLIC` is recommended during setup.
- **Session termination:** FALLBACK if the management role is not a member of `pg_signal_backend`. Without the privilege, `DROP DATABASE ... WITH (FORCE)` fails while a project session is open. The membership grants the right to terminate every non-superuser session in the cluster.
- **PG 19 maintenance checks:** bloat estimate and a `REPACK (CONCURRENTLY)` recommendation, a `pg_stat_autovacuum_scores` summary, `pg_stat_lock` lock distribution, a warning about MD5 password use.

### Backups

- Primary: cluster-level point-in-time recovery (PITR, WAL archiving with pgBackRest).
- Secondary: `qala project export` (schema + data + storage manifest + encrypted key bundle).
- If signing keys are not restored, all sessions become invalid; this is stated explicitly in the runbook.
- At least one restore drill per year; RPO and RTO targets are set as numbers.

### Running details

- `/health` and `/ready` are separate; while Postgres is not ready, the app waits instead of crashing and restarting.
- Graceful shutdown: accepting new requests stops, in-flight transactions finish, WebSockets are closed, pools are shut down.
- `scratch` + musl image; releases are signed and an SBOM is produced.
- How the "idle < 25 MB" target is measured: 1 project, 5 min idle, no WebSocket, RSS. The marginal memory cost per project is also measured; caches have a size ceiling and LRU.

## v2.3: Qwen and DeepSeek review

Two reviews (DeepSeek, 28 November; Qwen, 29 November 2026) were incorporated into this section. In case of conflict, the version table and the plan tables below take precedence; the detailed subsections have been adapted to them. Critical claims verified against their sources in the previous round: PostgreSQL 19 (19 November 2026), Wasmtime CVE-2026-115889 / 115893 (CVSS 9.9, 19 October 2026) and rmcp CVE-2026-64684 (CVSS 6.8) are real. The plan tables show only what was adopted; the v2 invariants (single binary, deny-by-default, `ScopedTx`, `Ident`, `Secret<T>`, `VerifiedClaims`, `qala-egress`) are kept unchanged. `[K..]` references are the Qwen sources at the end of the document.

### Version pinning and CI rules (first sprint)

| Dependency | Decision | Rationale |
| --- | --- | --- |
| `wasmtime` | LTS ≥ 48.0.7 (or ≥ 50.0.0); `deny.toml` bans older versions | Two sandbox escapes originating in Cranelift; fuel/epoch do not protect against these bugs |
| `rmcp` | ≥ 2.1.0; client transport through `qala-egress` | Custom headers leaked on cross-origin redirects (Qala is mostly an MCP server, so the impact is limited) |
| TLS provider | `rustls` + `ring`, `default-features = false` across the workspace; CI: `cargo tree -i aws-lc-rs` must be empty | `aws-lc-rs` needs C/cmake and breaks the static musl target |
| `sqlx` | 0.9 series; runtime and TLS features are separate | Feature names changed; exact names are verified while writing the code |
| `jsonwebtoken` | 10.x, `rust_crypto` backend | Backend choice is mandatory; pure Rust Ed25519 is compatible with musl |
| `pgrx` | 0.20.x | Final PG 19 support |
| PostgreSQL version | 19 (single target; nothing before 19 is supported) | PG 19 (19 November 2026) is the base version: REPACK, ON CONFLICT DO SELECT and WAIT FOR LSN in core; `qala doctor` reports FAIL on versions older than PG 19 |
| `axum` | 0.8 series | Stable line [K36] |
| `tower-http` | 0.6 series | axum 0.8.9 requires `^0.6.8`; adding 0.7 could compile two versions side by side |
| Rust | edition 2024 | No migration cost for a new project |

Two required checks are added to CI: `cargo deny check advisories` (zero tolerance for wasmtime and rmcp) and the ring discipline check. The default refresh token grace window goes from 10 s to **30 s** (parallel refresh on mobile); the security floor stays at 60 s.

PG 19-specific paths (`COPY (FORMAT JSON)`, `ON CONFLICT DO SELECT`) are now part of the base version: there is no version-gated dual path, the single code path is PG 19. Effects: a zero-copy JSON stream, single round trip upsert and idempotency (Y16), \`REPACK (CONCURRENTLY)\` for bloat cleanup (qala-housekeeping), \`WAIT FOR LSN\` for read replicas (v0.3). Until PG 19 becomes common on managed Postgres services, Docker or self-managed deployment is recommended.

### Adopted for v0.1.1

| Code | Feature | Phase | Summary |
| --- | --- | --- | --- |
| Y2 | Project recycle bin | 0 | `soft_deleted` (default 7 days, floor 1 day) → `deleting`; on soft delete the pool closes immediately and the API returns 410; undone with `qala project restore <id>` |
| Y3 | Session and device management | 1 | `GET /v1/auth/sessions`, `DELETE /v1/auth/sessions/{id}`; revocation closes the refresh family and increments `tv`, it cannot refresh even within the grace window |
| FK | Foreign key lint rule | 2 | Referential integrity checks bypass RLS; a user can probe for existence by pointing an FK at someone else's row id. `qala.lint()` and `qala-policy` require a composite FK `(owner_id, id)`; "user A cannot link to B's row with an FK" is added to the RLS matrix |
| Y7 | Aggregate queries | 2 | `?select=amount.sum()&group_by=`; `aggregates_enabled` per table, **off by default**; groups ≤ 1,000; subject to the column privilege matrix; fuzz targets are extended |
| Y8 | Full-text search helpers | 2 | "Search column" in the console → `tsvector` + GIN template; `?fts=` → parameterized `websearch_to_tsquery`; Turkish `regconfig` |
| Y13 | Scannable key format | 3 | `qala_sk_<v1>_<project>_<random>_<crc32>`: the project id is resolved without going to the DB, immediate rejection on the wrong project; `qala secrets scan <dir>` repo scanning; old keys stay valid |
| Y14 | Key lifecycle | 3 | `expires_at`, `last_used_at` (aggregated in memory), an overlap window of ≤ 24 hours on rotation, IP/CIDR binding, per-key rate limit |
| Y15 | Usage metering and quotas | 3 | `usage_daily` + hourly rollup; `GET /admin/v1/usage`; soft (warning) and hard (429/507) quotas; auth sign-ins are outside quotas |
| Y16 | `Idempotency-Key` store | 3 | 24 hour retention, 422 if the body fingerprint does not match, `Idempotent-Replay: true` on replay; also wired to forms and webhook triggers |
| Y11 | RLS policy simulator | 4 | The `SimulationTx` type has no `commit()`, rollback on Drop: writing from the simulator does not compile |
| Y17 | MCP stateless alignment | 4 | Target MCP 2026-07-28 (sessionless Streamable HTTP, no sticky sessions needed across multiple nodes), RFC 9728 metadata, `readOnlyHint` / `destructiveHint`; the Tasks extension is not implemented, long jobs use a `qala-jobs` job id |
| Y18 | Security Center + audit export | 4 | `qala.lint()` findings, `UnsafeOverride` register, devices, key health; `GET /admin/v1/audit/export` streamed JSON/CSV |
| Y21 | Replay cursor | 5 | Opaque cursor `(partition_id, seq)` on `change_log`; `GET /v1/realtime/replay?since=`; RLS applies; `resync_required` if outside retention |
| Y25 | Realtime channel authorization | 5 | Broadcast/presence channels are checked through `ScopedTx`; presence can only be written on behalf of one's own `UserId` (at the type level) |
| D12 | Conditional write on storage completion | 5 | The last step uses `If-None-Match: *` / ETag `If-Match`; no duplicate blob after a crash; a "kill at completion" point is added to crash injection |
| — | Small additions | 0–4 | `/v1/openapi.json` via `utoipa` (types from `qala-types`); optional OTLP export via `tracing-opentelemetry` (`otel` feature, a span for every `ScopedTx`); a property test for the parser that "no `RawName` ever enters the generated SQL" |

### Adopted for v0.2

| Code | Feature | Summary |
| --- | --- | --- |
| Y5 | Step-up authentication | `amr` and `auth_time` in the JWT; changing email, adding a passkey, creating a key and deleting an account require fresh authentication; `StepUp<T>` is constructed only by the verifier |
| Y6 | Generic OIDC bridge | Code + PKCE sign-in for Keycloak/Authentik/Zitadel; account linking only with a verified email; requests go through `qala-egress` |
| Y9 / Y10 | Vector search and embedding pipeline | pgvector ≥ 0.8; `hnsw.iterative_scan = strict_order` inside `ScopedTx`: k results guaranteed even while the RLS filter eliminates candidates; embedding jobs via the outbox + an `EmbeddingProvider` adapter, all requests through `qala-egress` |
| Y27 | Optional process isolation | `hooks.isolation = "process"`: in untrusted multi-tenant deployments plugins run in separate worker processes with seccomp; default is `in-process` (the idle RAM target is preserved) |
| Y28 | Signed plugins | `qala plugin add --verify` (sigstore); a policy to reject unsigned plugins; re-approval for permission changes on update; SBOM |
| Y29 | Webhooks v2 | Standard Webhooks headers (`webhook-id`, `-timestamp`, `-signature`); `POST /admin/v1/webhooks/{id}/replay`; a circuit breaker per endpoint; deliveries are idempotent by `delivery_id` |
| Y30 | Backups v2 | PG 17+ incremental backups, `qala restore --as-project`, quarterly automatic restore drill (RPO/RTO report) |
| Y31 | Crypto-shredding + DSAR | A DEK per user; `qala user forget` destroys the DEK (step-up required); `POST /v1/auth/user/export` as an async job, signed URL; for KVKK/GDPR |
| Y32 | Anonymized branch/export | `qala project branch --anonymize`; deterministic masking; branch TTL |
| Y19 | Forms v2 | Signed notification webhooks (Y29), file field (storage pipeline + quarantine) |
| Y22–Y24 | SSE fallback transport, tus resumable uploads, presigned direct uploads | Networks where WS does not get through, large files, saving Qala bandwidth |

### Deferred and rejected

- **v0.3 or later:** adaptive admission control (Y1; first measure whether the fixed threshold is inadequate), DBSC (Y4, Chrome only and new), index advisor (Y12), Terraform provider (Y20), Component Model plugins (Y26, WASI 0.3 is young), zero-downtime migration planner (Y33), read replicas (Y34), offline sync research (Y35).
- **v0.3 or later (additional):** in-app notification center (can already be built today with a user table + realtime); retention and archiving for user tables (needs a separate design because it deletes data: off by default, no `DROP` until the archive is verified).
- **Rejected:** `fastauth` / `rullst-auth` (putting young crates on the auth path goes against the design); RLS generation with `casbin` / `oso` (RLS must stay the single source of truth); cross-node rate limit state with `DashMap` (it is in-process; sharing goes through Postgres via `RateStore`); GraphQL, SAML, Valkey, Citus, io\_uring (same reasons as in v2 and the previous round).

### Most critical findings of the research

1. **PostgreSQL 19 is out (19 November 2026).** `COPY (FORMAT JSON, FORCE_ARRAY)` simplifies the zero-copy JSON path; `REPACK (CONCURRENTLY)` moves bloat cleanup into core; `WAIT FOR LSN` makes the read replica decision (deferred in v2) concrete; `INSERT ... ON CONFLICT DO SELECT` handles upsert and idempotency in a single round trip; multi-channel scaling of LISTEN/NOTIFY improves. (Decision: single target PG 19.) [K1, K2, K5, K35]
2. **Two critical sandbox escapes in Wasmtime (CVE-2026-115889, CVE-2026-115893; CVSS 9.9, October 2026).** Originating in Cranelift; fixed in 36.0.19 / 48.0.7 / 49.0.4 / 50.0.0. `qala-hooks` should be pinned to the LTS line (≥48.0.7), `cargo-deny` should ban older versions, and optional process isolation should be added for untrusted multi-tenant deployments (Y27). [K10, K11]
3. **CVE-2026-64684 in the official Rust MCP SDK (rmcp):** custom headers leaked to the new origin on redirects; fixed in 2.1.0. In addition, **the MCP 2026-07-28 specification moved to a stateless core**, which is ideal for Qala's multi-node architecture; `qala-mcp` should target this version (Y17). [K14, K15, K17]
4. **Version drift:** sqlx 0.9.1 (feature names changed, TLS provider selection split out), jsonwebtoken 10.x (crypto backend is a mandatory choice), rustls's default `aws-lc-rs` provider needs cmake/C. **For the "static musl binary without C dependencies" goal, the `ring` provider must be pinned explicitly**. [K7, K8, K9]
5. **DBSC (Device Bound Session Credentials) shipped with Chrome 146 (April 2026).** By binding cookie-mode sessions to a device key it neutralizes infostealer cookie theft; optional DBSC support should be added to Qala's cookie mode (Y4). [K21]

### Phase 0: Foundation

#### A) Research findings

**PostgreSQL 19 (19 November 2026)** directly affects provisioning, maintenance and doctor: [K1, K2]

- `REPACK` / `REPACK (CONCURRENTLY)`: does the locking bloat cleanup of `VACUUM FULL`/`CLUSTER` without blocking reads/writes; the `pg_repack` extension is no longer needed.
- Autovacuum: parallel index vacuum (`autovacuum_max_parallel_workers`), priority scoring, visibility-map marking during reads; new `pg_stat_autovacuum_scores`, `pg_stat_lock`, `pg_stat_recovery` views.
- `EXPLAIN (ANALYZE, IO, WAL)` and `auto_explain.log_io`: observability of PG 18 AIO activity.
- JIT is now off by default; in builds with LZ4 support the TOAST default is `lz4`; `md5` authentication warns after succeeding (deprecated in PG 18); server-side SNI (`pg_hosts.conf`).
- Logical replication: `wal_level` automatically becomes `logical` when the first slot is created (`effective_wal_level`); the `retain_dead_tuples` subscription option; sequence replication.
- `INSERT ... ON CONFLICT DO SELECT`: returns the existing conflicting row with `RETURNING`, so "get or create" takes a single network round trip.

**PostgreSQL 18 (25 September 2025)**, features carried into PG 19: [K3, K4]

- AIO subsystem (`io_method=worker|io_uring`); in PG 19 the number of workers is tuned automatically with `io_min_workers`/`io_max_workers`.
- Built-in `uuidv7()`; virtual generated columns; planner statistics preserved across upgrades; OAuth 2.0 authentication infrastructure (libpq device flow).

**sqlx 0.9.1** (18 November 2026): the Postgres driver is pure Rust, `forbid(unsafe_code)`; runtime and TLS features are split; the `.sqlx` offline cache flow is unchanged. [K7]

**PG 14 EOL in November 2026** (last minor release 14.25, 12 November 2026); Qala's `qala doctor` already reports FAIL on versions older than PG 19. [K35]

#### B) Corrections to the v2 design

- **D1, test matrix:** `tests/` on PG 19 + self-managed / managed; the extension CI with pgrx 0.20.x also on PG 19. [K1, K13]
- **D2, sqlx 0.9 migration:** workspace dependency `sqlx = { version = "0.9", default-features = false, features = ["runtime-tokio", "tls-rustls-ring-webpki", "postgres", "migrate", "json", "uuid"] }`; the `.sqlx/` cache is regenerated. [K7]
- **D4, ring discipline:** `default-features = false` + ring in every crate that carries TLS (sqlx, reqwest, lettre, tokio-tungstenite); CI checks that `cargo tree -i aws-lc-rs` is empty. [K9]
- **D10, doctor PG 19 checks:** bloat estimate + a `REPACK (CONCURRENTLY)` recommendation, a `pg_stat_autovacuum_scores` summary, `pg_stat_lock` lock distribution, an md5 usage warning, `age(datfrozenxid)` (existing). Output is still OK/WARN/FALLBACK/FAIL + JSON.
- **D11, uuidv7 ids:** `job_id`, `request_id` and webhook delivery ids are uuidv7 (time-ordered → index locality, keyset pagination). On the Rust side the `uuid` crate v7 feature; on the DB side the built-in `uuidv7()`. `ProjectId` stays an integer (the `p_<id>_` role prefix does not change). The realtime ticket is **not uuidv7**: it is a value that grants access on its own, and [RFC 9562](https://www.rfc-editor.org/rfc/rfc9562.html) forbids using UUIDs for that purpose; it is 32 random bytes.

#### C) New features

##### Y1: Adaptive admission control (CoDel/AIMD) · v0.3+ (deferred: first measure whether the fixed threshold is inadequate) · S

In v2, if a budget permit cannot be obtained within 250 ms, 503 is returned. A fixed threshold is independent of the load profile: it causes needless rejections in short bursts and needless waiting in long queues. The EWMA of the `BudgetPermit` wait time is measured; if queue latency rises above the target (e.g. 20 ms), the concurrency ceiling is lowered with AIMD and an early `503 + Retry-After` is returned; once back to normal, the ceiling is raised slowly. The mechanism lives in `qala-db`; the `ScopedTx` contract does not change.

```rust
pub struct Admission { ewma: Ewma, limit: AtomicU32 }   // qala-db, never leaks out without a permit
// begin() first calls Admission::try_acquire() for early rejection; then the budget semaphore.
```

**Acceptance criteria:** in the load test the p99 queue wait stays below the target; the rejection rate is no worse than the fixed-threshold baseline; RAM does not bloat.

##### Y2: Project recycle bin · Phase 0 · v0.1.1 · S

The `deleting` state is split into two stages: `soft_deleted` (default 7 days, configurable floor 1 day) → `deleting`. On soft delete the pool is closed on all nodes immediately and the API returns 410; the `DROP DATABASE` outbox step runs with a delay. `qala project restore <id>` and `POST /admin/v1/projects/{id}/restore` revert the state; the reconciler hands expired soft-deleted projects over to the normal deletion flow.

**Acceptance criteria:** no orphan database/blob over 100 rounds of crash injection; the connection hygiene test passes after a restore; quota is not deducted during soft delete, but disk usage is reported.

### Phase 1: Auth

#### A) Research findings

- **NIST SP 800-63B-4 (July 2025):** the v2 password policy (15 character floor, required blocklist, ban on character class rules, no periodic change) matches the current version; no change needed.
- **jsonwebtoken 10.x:** the crypto backend moved behind a trait; choosing `rust_crypto` verifies Ed25519 in pure Rust (RustCrypto), compatible with the musl target. [K8]
- **DBSC in Chrome 146 (April 2026):** session cookies are bound to a TPM-backed key on the device; a stolen cookie cannot be used without producing a proof. Production experience reports (August 2026) say the registration challenge is carried in a response header, and that the short-lived cookie + refresh endpoint model makes infostealer attacks ineffective in practice. [K21]
- **FIDO Credential Exchange (CXP/CPF):** drafts published in October 2024 for moving passkeys between providers; as of 2026 ecosystem support is still at an early stage, so this is an item to watch, not to implement. [K22]
- **webauthn-rs** is actively maintained (October 2026 release); 1Password's `passkey-rs` is an alternative for the WebAuthn L3 client side, while webauthn-rs remains suitable on the server side. [K23]
- **RFC 9700 (BCP 240, January 2025)** OAuth security best practices; **RFC 9449 DPoP** token binding. OAuth flows (Phase 6) are audited against these two.

#### B) Corrections to the v2 design

- **D3, jsonwebtoken 10.x `rust_crypto`:** the single constructor of `JwtVerifier` does not change; the backend feature is pinned in the workspace. [K8]
  - **Changed during implementation (2026-12-09):** the `rust_crypto` feature pulls in the `rsa` crate (RUSTSEC-2023-0071, no fixed version; `cargo deny` rejects it). Since Qala accepts only EdDSA, signing / verification is done with `ring`, which is already in the tree; JWS parsing is ~60 lines, a single algorithm (`alg: none` / algorithm confusion is structurally impossible). For external verifiers, the JWKS still publishes standard Ed25519 (`OKP`).
- **Conditional UI** (autocomplete="username webauthn") in passkey registration/ceremonies is supported on the SDK side; the webauthn-rs version is kept current in CI. [K23]

#### C) New features

##### Y3: Session and device management · Phase 1 API + Phase 4 console · v0.1.1 · S

Refresh families already live in the `auth` schema; metadata is added: device name (from the UA), IP hash (daily salt, the same as for forms), created/last used, relation to `tv`. Endpoints: `GET /v1/auth/sessions` (the user's own families), `DELETE /v1/auth/sessions/{id}` (family revocation + `tv` increment). A "Devices" tab in the console; "sign out all other devices" in one click.

**Acceptance criteria:** a revoked family cannot refresh even within the 30 s grace window; the list shows only the families of the `Ctx<Authed>` owner (added to the RLS test matrix).

##### Y4: DBSC, device-bound sessions · v0.3+ (deferred: Chrome only and new) · M

Optional for projects that enable cookie mode. Registration: a DBSC challenge header in the successful sign-in response; the browser generates a device key and binds the session to the registration endpoint. Refresh: the `__Host-qala_sess_<pid>` cookie becomes short-lived (e.g. 15 min); the browser renews the cookie with a proof-signed refresh request, and the same rotation/grace rules as the refresh token family apply. In browsers that do not support it, the current behaviour continues unchanged (feature detection, not required).

```rust
pub struct DbscSession { family: SessionId, key_thumbprint: [u8; 32] }
// Refresh handler: Verified<DbscProof> extractor; a request without a proof is rejected at compile time.
```

**Security floor:** with DBSC on, the cookie lifetime floor is 60 min; turning it off does not count as breaching a floor (optional feature). **Acceptance criteria:** when the cookie and proof are captured separately (stolen cookie scenario), the refresh is rejected and the family is revoked; no regression in non-Chrome browsers. [K21]

##### Y5: Step-up authentication (ACR/AMR) · Phase 7 · v0.2 · M

In v2 there is MFA re-authentication only for the admin `UnsafeOverride`. This is generalized: `amr` (methods) and `auth_time` claims are added to the JWT; sensitive user endpoints (changing email, adding a passkey, creating an API key, deleting an account) require fresh authentication.

```rust
pub struct StepUp<T> { pub inner: T, pub at: UnixTime }   // constructed only by the verifier
// extractor: 401 + WWW-Authenticate: step_up unless auth_time ≤ 5 min AND amr ⊇ {mfa}
```

The SDK handles the `step_up` flow (passkey/TOTP/OTP). **Acceptance criteria:** a sensitive endpoint returns 401 with a stale `auth_time`; `StepUp` cannot be produced outside the `VerifiedClaims` constructor (type test).

##### Y6: Generic OIDC bridge · Phase 6 · v0.2 · M

v2 has external JWT **verification** (Clerk, Auth0, Keycloak, Firebase JWKS). What is missing is Qala starting an OIDC **sign-in flow** itself: for enterprise users with their own Keycloak/Authentik/Zitadel, `GET /v1/auth/oidc/{provider}/authorize` → code+PKCE → token → account linking. The `oauth2` + `openidconnect` crates (MIT/Apache-2.0); the redirect allowlist, `state`+`nonce`, and the rule of linking only with a verified email are exactly the same as OAuth; all outbound requests go through `qala-egress`. An RFC 9700 checklist is added to CI.

**Acceptance criteria:** the Keycloak integration test (testcontainers) passes; an OIDC account with an unverified email cannot be linked to an existing Qala account.

### Phase 2: Data API

#### A) Research findings

- **PG 19 `COPY (FORMAT JSON, FORCE_ARRAY)`:** `COPY (query) TO STDOUT (FORMAT JSON, FORCE_ARRAY)` produces a single JSON array as a **stream** (there is also an NDJSON mode). Without the memory/aggregation cost of the `json_agg` wrapper, the Rust side keeps forwarding the bytes without parsing. [K1, K5, K6]
- **PG 19 `ON CONFLICT DO SELECT`:** an upsert no longer needs a second query to return the conflicting row. [K1]
- **PG 18 virtual generated columns:** computed columns without storage cost; they cannot be indexed and cannot be INSERT/UPDATE targets, so the schema cache must know about them. [K3, K4]
- **PostgREST:** aggregate functions have existed since v12 (`?select=amount.sum()`); from v14 onward MAJOR.PATCH versioning (only even majors are released). The parity target for Qala's PostgREST-compatible query language becomes clear. [K20]
- **pgvector 0.8+:** iterative index scan (`hnsw.iterative_scan = strict_order`) solves the "not enough rows returned" problem when combining a filter with ANN. **This is critical for the correctness of vector search under RLS**: while the policy filter eliminates candidates returned by HNSW, the index keeps scanning until it finds enough results. `halfvec`, binary quantization and hybrid (BM25/RRF) patterns have matured. [K18, K19]

#### B) Corrections to the v2 design

- **D7, zero-copy JSON:** the `COPY (query) TO STDOUT (FORMAT JSON, FORCE_ARRAY)` stream is the single code path; it replaces the `json_agg` wrapper in the Data API module. CSV export was already a COPY stream. `statement_timeout` / `lock_timeout` also apply to COPY via `SET LOCAL`. [K5]
- **D8, upsert:** `Prefer: resolution=merge-duplicates|ignore-duplicates` (PostgREST compatibility); on PG 19 "get or create" is a single round trip with `ON CONFLICT DO SELECT ... RETURNING`. The `Idempotency-Key` store (Y16) uses the same mechanism.
- **Schema cache:** generated/identity columns are flagged; virtual columns are rejected as write targets during `Ident` resolution (not a type error but a resolution error, still through the single gate).

#### C) New features

##### Y7: Aggregate queries · Phase 2 · v0.1.1 · M

PostgREST parity: `?select=total:amount.sum(),count(),price.avg()&group_by=category`. An `aggregate` node is added to the `qala-query` grammar (pure crate, fuzz targets are extended). An `aggregates_enabled` setting per table, **off by default** (deny-by-default); RLS always applies; the upper bound on the number of groups is 1,000, and aggregates other than `count(*)` are subject to the column privilege matrix. No `?having=` in the first release (scope discipline).

**Acceptance criteria:** the RLS test matrix covers aggregate × actor combinations; the fuzzer finds no panic in 1 hour; aggregate queries are also subject to the 8 s time limit.

##### Y8: Full-text search helpers · Phase 2 · v0.1.1 · S

Template: when a "search column" is marked in the console, a migration for a `tsvector` generated column + GIN index is generated (a `qala-policy` template). Query: `?fts=websearch:<user text>` → `websearch_to_tsquery` (parameterized), ordering with a fixed `ts_rank` expression. The language is a project setting (a `regconfig` list including Turkish). An RPC template for highlighting (`ts_headline`). Compatible with keyset pagination.

**Acceptance criteria:** user text never enters SQL text under any condition (parameter test); with the Turkish `regconfig`, a sample query finds the correct stem.

##### Y9: Vector search (pgvector) · Phase 7 · v0.2 · L

`pgvector` is added to the extension allowlist (doctor: is it installed, is the version ≥ 0.8). `vector`/`halfvec` columns are typed in the schema cache; the query language is `?order=embedding.cosine_distance` + `?vector=embedding:[0.1,...]` + `?k=20` (or the `POST /v1/rpc/vector_search` template). Inside `ScopedTx`, `SET LOCAL hnsw.iterative_scan = 'strict_order'` and an upper bound on `hnsw.max_scan_tuples`: **k results guaranteed under the RLS filter**. Filtered search, embed depth and join limits apply unchanged; the brute-force fallback is subject to the time limit.

**Acceptance criteria:** the RLS matrix covers the vector column; a test that "the query returns k results when user A can see ≥ k rows" (iterative scan correctness); without an index the query is cut off at the 8 s limit. [K18, K19]

##### Y10: Embedding pipeline · Phase 7 · v0.2 · L

A column is marked as an "embedding source" (e.g. `body` → `body_emb`). An INSERT/UPDATE trigger writes a job to the outbox; a `qala-jobs` worker calls the `EmbeddingProvider` adapter (OpenAI-compatible HTTP, local Ollama/TEI; all through `qala-egress`, with a domain allowlist). The result is written only to the target column (service role, narrowed by column privileges); quota (tokens/day), retry + dead-letter, a `qala embeddings backfill <table>` command. A `qala.search` tool is added to MCP (read-only, uses the Y9 path).

```rust
#[async_trait]
pub trait EmbeddingProvider: Send + Sync {
    fn id(&self) -> &'static str;
    async fn embed(&self, texts: &[&str], model: &ModelId) -> Result<Vec<Vec<f32>>, EmbedError>;
}
```

**Acceptance criteria:** the queue does not bloat during a provider outage (bounded pending jobs); dead-letters are visible in the console; embedding text is not written to the log (Secret discipline, PII).

##### Y11: RLS policy simulator · Phase 4 console · v0.1.1 · M

"Why can't I see this row?": in the console an actor (anon / user A / service) and optionally a row are selected; the server opens a transaction **that can only roll back**, with that actor's role and claims, runs the query and reports which policy eliminated it (`EXPLAIN` + step-by-step policy evaluation).

```rust
pub struct SimulationTx<'a> { tx: ScopedTx<'a> }   // NO commit(): read-only at the type level
impl SimulationTx<'_> { pub async fn explain_access(&self, q: &Query<Ident>) -> AccessReport { ... } }
// Drop → rollback. A write attempt from the simulator does not compile.
```

**Acceptance criteria:** the simulator can never change data (type test + integration test); the report reaches exactly the same decision as the scenarios in the RLS test matrix.

##### Y12: Query insights and index advisor · v0.3+ (deferred) · M

A per-project "Performance" tab in the console: `pg_stat_statements` (doctor: `shared_preload_libraries` check, FALLBACK in the managed profile), slow query list, `auto_explain` sampling (optional, `log_min_duration` floor 500 ms). Index advisor: "what if" analysis with `pg_qualstats` + **HypoPG**; the index suggestion is shown with a real cost estimate, creation in one click (`CREATE INDEX CONCURRENTLY`, through the user migration path). On PG 19, plan pinning with `pg_plan_advice`/`pg_stash_advice` is offered as an advanced option. [K32, K1]

**Acceptance criteria:** a suggested hypothetical index reports the cost difference without creating a real index; in the managed profile, if the extension is missing, the advisor falls back to an EXPLAIN-based heuristic mode and labels this clearly.

### Phase 3: Rate limiting + keys

#### A) Research findings

- The `governor` (GCRA) design is still valid; PG 19's UNLOGGED table and LISTEN/NOTIFY improvements ease the quota leasing path. No change needed.
- **Secret scanning ecosystem:** GitHub and similar scanners can verify key formats that contain a provider prefix + a checksum offline. Qala already has `pk_`/`sk_` prefixes; if a checksum is added, leaked keys are caught by repo scanning.
- The **Standard Webhooks** specification (webhook-id/-timestamp/-signature headers, HMAC-SHA256, a list of multiple signatures) has become an industry standard; Y29 and Y19 use it. [K27]
- **RFC 9700** OAuth BCP: the checklist for key/token endpoints.

#### B) Corrections to the v2 design

- Quota leasing and GCRA are kept unchanged; the Postgres implementation of `RateStore` is tested on PG 19.
- The key format change is backward compatible: old keys stay valid, newly issued ones use the new format.

#### C) New features

##### Y13: Scannable key format · Phase 3 · v0.1.1 · S

New format: `qala_sk_<v1>_<project>_<base62(24 bytes)>_<crc32>`. The project id is resolved without going to the database (immediate rejection on the wrong project); thanks to the version field and the CRC32 checksum (base62), scanners can discard random strings and verify real keys offline. The `qala secrets scan <dir>` command (regex + checksum, `crc32fast` MIT/Apache) scans repos/CI; applying to the GitHub secret scanning partner program is optional. Old keys stay valid indefinitely; the new format is recommended on rotation.

**Acceptance criteria:** the scanner finds the test keys in a fixture repo; zero false positives on a 1 MB random corpus; the key itself is still stored only as a `TokenHash`.

##### Y14: Key lifecycle · Phase 3 · v0.1.1 · S

Added to `api_keys`: `expires_at` (optional, no expiry by default; the console suggests 90 days), `last_used_at` (in-memory aggregation + incremental writes every 5 s, the existing mechanism), an **overlap window** for rotation (two active `sk_` keys with the same scope, the old key valid for a configurable period of up to 24 hours), per-key rate limit overrides and optional IP/CIDR binding (the same prefix tree as the firewall module). All audited.

**Acceptance criteria:** an expired key gets 401; the old key gets 401 outside the rotation window; writing `last_used` does not cause a DB write per request.

##### Y15: Usage metering and quotas · Phase 3 (metering) + Phase 7 (billing adapter) · v0.1.1 · M

`usage_daily` already exists; an hourly rollup is added and exposed via `GET /admin/v1/usage?project=&from=&to=` (requests, egress bytes, storage bytes, realtime connection-minutes, SMS, embedding tokens). **Soft/hard quotas** per project: a warning on soft (email + Standard Webhooks notification), the relevant module returns 429/507 on hard. Billing-ready export: a Stripe meter event adapter (optional feature, through `qala-egress`); the core does no billing, it only provides metering.

**Acceptance criteria:** when a quota is exceeded only the relevant module stops (auth sign-ins are outside quotas); metering writes cause no hot rows (the existing aggregation mechanism); the usage API is protected by the Management API permission model.

##### Y16: Idempotency-Key store · Phase 3 · v0.1.1 · S

The `Idempotency-Key` mentioned in the Data API becomes concrete: `qala.idempotency_keys(project, key, fingerprint, response, created_at)` with 24 hour retention (a housekeeping partition). Atomic "get or create" with `INSERT ... ON CONFLICT DO SELECT`. 422 if the body fingerprint does not match; on a repeated request the stored response is returned with the `Idempotent-Replay: true` header. The same mechanism is wired to form submission and webhook trigger endpoints.

**Acceptance criteria:** 100 parallel requests with the same key produce a single response (load test); a fingerprint mismatch is rejected; after retention the key can be reused.

### Phase 4: SDK + Console + Forms + MCP

#### A) Research findings

- **MCP 2026-07-28 specification:** the protocol core is **stateless**; the session handshake and the `Mcp-Session-Id` header were removed; every request is independent, which simplifies horizontal scaling and load balancing. The experimental Tasks primitive from 2025-11-25 was removed from the core and moved to an extension with SEP-2663 (April 2026). [K15, K16]
- **rmcp (official Rust SDK):** implements 2026-07-28, compatible with 2025-11-25 and earlier. **CVE-2026-64684:** `StreamableHttpClientTransport` carried custom headers to the new origin on cross-origin redirects; fixed in 2.1.0. [K17, K14]
- **MCP authorization:** OAuth resource-server model, RFC 9728 Protected Resource Metadata and RFC 8707 Resource Indicators; a natural fit with Qala's per-project `iss`/`aud` JWT.
- **ALTCHA:** the PoW-based core is the same; **Sentinel** (self-hosted, commercial) emerged as an enterprise option; it can be added as an adapter, with no dependency in the core. [K33]
- Console: Svelte 5 (runes) is stable; ts-rs type generation has not changed.

#### B) Corrections to the v2 design

- **D6, rmcp ≥ 2.1.0** is pinned; the MCP client transport (the scenario of connecting to remote MCP servers) is replaced with the `qala-egress` client or its redirect policy is disabled; the egress gate is already the structural fix for this CVE pattern. [K14]
- **D13, qala-mcp targets 2026-07-28** (stateless Streamable HTTP) + a 2025-11-25 compatibility mode. The Tasks extension is **not implemented** (experimental); long jobs are handled with tools that return a job id through `qala-jobs`, which is compatible with the stateless core.
- MCP tokens: a per-project short-lived token (v2) + `aud` binding (`VerifiedClaims` already has a single constructor) + an RFC 9728 metadata endpoint.

#### C) New features

##### Y17: MCP v3 alignment · Phase 4 · v0.1.1 · M

`/mcp` is stateless Streamable HTTP; `/.well-known/oauth-protected-resource` (RFC 9728) is published per project. Tool annotations: read tools `readOnlyHint=true`, write tools `destructiveHint=true` + console approval (v2 rule) + asking the user for explicit approval via elicitation (in 2025-06-18+ clients). The schema is offered as an MCP **resource** (`qala://schema/<table>`); starter **prompt** templates are added. Table contents stay marked as "data" (prompt injection defense, v2).

**Acceptance criteria:** the MCP client test passes behind two nodes without sticky sessions; a write tool does not run without approval; the rmcp version audit is green in CI. [K14, K15, K17]

##### Y18: Console Security Center + audit export · Phase 4 · v0.1.1 · M

Scattered security screens in one center: `qala.lint()` findings (FORCE RLS, WITH CHECK, security_invoker, column privileges), the `UnsafeOverride` register (reason + persistent warning), devices (Y3), abuse statistics (existing), key health (Y14). **Audit export:** `GET /admin/v1/audit/export?format=json|csv` (streamed from the partitioned `audit_log`) and a SIEM webhook (signed with Standard Webhooks, through `qala-egress`, domain allowlist). The 30 day retention floor (v2) is kept.

**Acceptance criteria:** the export is streamed (not buffered in memory); the SIEM webhook passes signature verification; the read-only role has no export permission.

##### Y19: Forms v2 · Phase 4 (signatures) + Phase 7 (file field) · v0.2 · M

- Form notification webhooks are signed with **Standard Webhooks** (Y29 infrastructure). [K27]
- **File upload field:** a `file` field in the form definition; the submission goes through the storage pipeline (MIME detection, size, optional ClamAV) and is subject to the bucket rule flagged for bot protection; the file of a submission that lands in the spam box is kept in quarantine.
- **ALTCHA Sentinel adapter** (an optional `CaptchaVerifier` implementation, for self-hosted deployments); the default layers 1–5 do not change, no data goes to a third party. [K33]
- Form analytics: conversion rate, per-layer rejection/spam statistics (merged with the existing "Abuse" screen).

**Acceptance criteria:** a form submission with a file is rejected without PoW + a signed token; an infected file goes to quarantine, not the spam box, and is written to the audit log.

##### Y20: Terraform provider + GitOps · v0.3+ (deferred) · M

The Management API was already designed for CLI/MCP/Terraform. `terraform-provider-qala` (separate repo, Go, as required by the Terraform ecosystem; MPL-2.0, on the allowlist): `qala_project`, `qala_settings`, `qala_bucket`, `qala_form`, `qala_api_key` resources; import support. `qala settings push --plan` produces a dry-run diff (similar to a Terraform plan); drift detection runs in CI with `qala settings diff`. Secret values are never written to state in plain text (write-only arguments + envelope-encrypted storage).

**Acceptance criteria:** `terraform apply` sets up a project + settings + bucket from scratch; `plan` produces an empty diff (idempotent); no raw secret is found in the state file.

### Phase 5: Realtime + Storage

#### A) Research findings

- **PG 19 LISTEN/NOTIFY:** scaling improvements for multi-channel workloads; this strengthens v2's NOTIFY-based fan-out decision. [K1]
- **WALRUS (Supabase Realtime):** a logical replication slot + RLS checks over WAL; no 8 KB NOTIFY limit and no queue overflow risk, high delivery durability; the cost is slot management, the risk of WAL accumulation, and complexity. PG 19 raises `wal_level` automatically with the first slot and adds `retain_dead_tuples`, so the cost drops but does not disappear. **Decision: v0.1 keeps NOTIFY + change_log; WAL-based delivery is a v0.3 research item (together with Y35).** [K26, K1]
- **S3/R2 conditional writes:** `If-None-Match` / `If-Match` are evaluated atomically on PutObject (R2 docs, November 2026); a building block for upload completion and deduplication. [K25]
- **tus (resumable upload):** on the Rust side, `tus-rs` (typed header/storage/locking/hook traits) and `fileloft-axum` (April 2026, composable crates) are maturing; an adapter or a built-in implementation after a license audit. [K34]

#### B) Corrections to the v2 design

- **D12, conditional write on storage completion:** the last step of the pending row → streamed write → completion flow is done with `If-None-Match: *` (or ETag `If-Match`); duplicate blobs/overwrites on retry after a crash are structurally prevented. A "kill at completion" point is added to the crash injection test. [K25]
- **Public bucket CDN caching:** `Cache-Control: public, max-age=31536000, immutable` for content-addressed keys; a short TTL + surrogate-key purge for overwritable keys (an outbox step after the write). **Deletion also triggers a purge** (file, project or KVKK deletion); if the CDN does not support purge, `immutable` is not used and a short TTL applies. The render preset cache (existing) follows the same rules. The separate cookieless domain rule does not change.
- Realtime: the NOTIFY queue alarm (`pg_notification_queue_usage()`) is kept unchanged.

#### C) New features

##### Y21: Resume point (cursor) and replay API · Phase 5 · v0.1.1 · S

`change_log` was already the webhook source and the resume point; this is formalized: an opaque cursor `(partition_id, seq)` in base64. `GET /v1/realtime/replay?table=&since=<cursor>&limit=`: RLS applies (DELETE privileges from the old row copy, the existing rule), retention 2 days (v2). The SDK resyncs with replay instead of a full refetch; when a subscription drops, only the missed events are fetched.

**Acceptance criteria:** in a scenario with 1,000 subscribers + a network outage, replay returns the missed events completely and filtered by privileges; if the cursor is outside retention, a clean `resync_required` signal is returned.

##### Y22: SSE fallback transport · Phase 7 · v0.2 · M

`GET /v1/realtime/stream?ticket=<one-time>` → `text/event-stream`; a fallback on proxy/mobile networks where WebSocket does not get through. The `Last-Event-ID` header resumes with the Y21 cursor. The same batched read, backpressure and privilege change rules apply (since it is one-way, it does not accept broadcast/presence from the client). The connection budget and rate limit are shared with WS.

**Acceptance criteria:** an SSE client sees the same event order as WS; a slow SSE client does not bloat memory (bounded queue + resync); the ticket is single use.

##### Y23: Resumable uploads with tus · Phase 7 · v0.2 · M

`/v1/storage/tus` (creation, HEAD, PATCH, DELETE): quota is **reserved** at creation (atomically, the existing quota transaction); PATCH streams map to S3 multipart (append on local disk); completion uses the D12 conditional write; expired partial uploads are cleaned up by the housekeeping GC (the multipart lifecycle rule already existed). If the bot protection flag is required on the bucket, the creation endpoint takes `Verified<ChallengeToken>`. The `tus-rs` trait contract as an adapter, or a built-in implementation (after a license audit). [K34, K25]

**Acceptance criteria:** a 100 MB upload is interrupted and resumed 10 times and produces a single blob; the quota reservation does not leak after a crash (crash injection); a partial upload is GC'd within 24 hours.

##### Y24: Presigned direct uploads · Phase 7 · v0.2 · M

`POST /v1/storage/upload-url` → a short-lived (≤ 15 min) presigned PUT + a pending row; the client sends the bytes **directly to S3/R2** (no Qala bandwidth used). Completion: the client calls `POST /v1/storage/complete` → the server verifies size/MIME with HEAD, deducts quota, and the processing pipeline runs asynchronously (the existing queue). The `StorageBackend::presign` trait already existed; on the local disk adapter this endpoint returns 501 (consistent with the rule that S3 is required with multiple nodes).

**Acceptance criteria:** a file uploaded with a presigned URL goes through the pipeline; an oversize file is rejected at completion and the blob is GC'd; no upload is possible after the signed URL expires.

##### Y25: Realtime channel authorization · Phase 5 · v0.1.1 · S

RLS-backed authorization for broadcast/presence channels: a `qala.realtime_channels` table (channel name pattern, read/write policy) or a policy function; checked through `ScopedTx` on subscribe and publish (postgres_changes was already under RLS). A per-channel publish rate limit (governor) and a defense against presence spoofing (presence state can only be written on behalf of one's own `UserId`, at the type level).

**Acceptance criteria:** user A cannot subscribe/publish to B's private channel (a realtime channel column is added to the RLS matrix); presence cannot be written on behalf of someone else.

### Phase 6: Rust-specific extensions

#### A) Research findings

- **Wasmtime CVE-2026-115889 and CVE-2026-115893 (October 2026, CVSS 9.9):** Cranelift compiler bugs allowed a malicious WASM module to escape the sandbox (one of them specific to ARM64). Fixed on 19–20 October in 36.0.19, 48.0.7, 49.0.4, 50.0.0; unsupported lines did not get a patch. **LTS policy:** every 12th release is LTS (24, 36, 48, …), with 24 months of security support; other releases get 2 months. [K10, K11]
- **WASI 0.3 (11 June 2026):** async, built into the Component Model; supported by Wasmtime 45/46+, Rust bindings in the `wasip3` crate. With the Component Model, writing plugins in languages other than Rust (JS: componentize-js, Python: componentize-py) has become practical. [K12]
- **pgrx 0.20.1:** final PG 19 support; cross-platform packaging with `cargo pgrx package`. [K13]
- **Standard Webhooks:** the standard for signature headers and multiple signatures (key rotation). [K27]
- **PG 17 incremental backups:** `pg_basebackup --incremental` + `pg_combinebackup`; a lightweight alternative, with pgBackRest remaining primary.

#### B) Corrections to the v2 design

- **D5, wasmtime LTS pinning:** workspace `wasmtime = "48.0.7"` (LTS) or a newer supported line; bans for `wasmtime < 48.0.7` and `rmcp < 2.1.0` in `deny.toml`; a subscription to the security bulletin (Bytecode Alliance) is added to the operations runbook. The precompiled module cache is invalidated on a version change (the wasmtime version is added to the existing AOT cache key). Fuel + epoch + memory limits are kept unchanged. [K10, K11]
- **D9, pgrx 0.20.x:** extension CI on PG 19; the pure SQL fallback functions do not change. [K13]
- An `abi` field is added to the plugin manifest (Y26, deferred); existing manifests default to `abi = "core"` (backward compatible).

#### C) New features

##### Y26: Component Model plugins (WASI 0.3) · v0.3+ (deferred: WASI 0.3 is young) · L

`abi = "core" | "component"` is added to `qala-plugin.toml`. On the component path, the host interface is defined with WIT:

```wit
// wit/qala-plugin.wit
package qala:plugin@0.3.0;
interface host {
  query: func(request: string, body: option<string>) -> result<string, error>; // Data API query language, not raw SQL; caller's Ctx + RLS
  fetch: func(req: request) -> result<response, error>;                        // manifest permissions + egress
  log: func(level: level, msg: string);
}
world hook { import host; export handle: func(event: event) -> result<action, error>; }
```

SDKs: Rust (`wasip3` + `wit-bindgen`), TypeScript (componentize-js), Python (componentize-py); the same conformance test suite passes in all three languages. Fuel/epoch/memory limits also apply to components (wasmtime supports this); with the `hooks` feature off, nothing enters the binary. The core wasm (MVP) path is kept for v0.1 plugins. [K12]

**Acceptance criteria:** the same watermark plugin is built in three languages and passes the conformance test; a call to a capability outside the manifest gets an error; exceeding 16 MB of memory and the fuel limit is stopped by interruption.

##### Y27: Optional process isolation · Phase 6 · v0.2 · M

Defense in depth after CVE-2026-115889/115893: a `hooks.isolation = "process"` setting for untrusted (multi-tenant SaaS) plugins. The plugin runs in pooled, separate worker processes (Unix socket IPC, seccomp-bpf via `seccompiler`, no-new-privs, RLIMIT); wasmtime still applies fuel/epoch in the main process. The default is `in-process` (trusted, single-tenant deployments; the < 25 MB RAM target is preserved); a cost of ~+8 MB per process is documented. Setting scope: server → project.

**Acceptance criteria:** when a worker process is killed, the request gets a clean error and the main process is unaffected; an attempt to violate the seccomp profile is written to the audit log; in the default mode the idle RAM measurement does not change. [K10]

##### Y28: Signed plugins and registry policy · Phase 7 · v0.2 · M

`qala plugin add --verify` verifies a cosign/sigstore signature (`sigstore-rs`, Apache-2.0); server policy: rejecting unsigned plugins (off by default, on in the enterprise profile), an organization allowlist, a plugin SBOM and a **permission diff** on update (a version that requests a new capability requires re-approval; this extends the existing manifest approval). A plugin registry is left to v0.3; in v0.2 signatures + policy are enough.

**Acceptance criteria:** an unsigned plugin cannot be installed while the policy is on; an update that widens permissions does not activate without approval; the SBOM is produced with `cargo cyclonedx`.

##### Y29: Webhooks v2 (Standard Webhooks) · Phase 6 · v0.2 · M

The delivery format moves to the standard: `webhook-id`, `webhook-timestamp`, `webhook-signature` (HMAC-SHA256, `v1,<base64>`; a list of multiple signatures during rotation). The `standardwebhooks` crate (MIT) or a built-in equivalent. New: **replay** (`POST /admin/v1/webhooks/{id}/replay`, from the `webhook_deliveries` partition, 14 days), a circuit breaker per endpoint (suspension + notification after N consecutive failures), event catalog types generated from ts-rs. SSRF protection (`qala-egress`) and retry/backoff (v2) are kept unchanged. [K27]

**Acceptance criteria:** the standard's reference verifier accepts the signatures; a replay goes out with the same `webhook-id` (consumer deduplication); the circuit breaker sends a suspension email.

##### Y30: Backups v2 · Phase 6 · v0.2 · M

- An **incremental backup** option (introduced in PG 17) (`pg_basebackup --incremental` + `pg_combinebackup`); pgBackRest PITR stays primary, this is the lightweight path for small deployments.
- **Restore into a new project:** `qala restore --as-project <new-name>`: a new `p_<id>` database + roles from the backup (the provisioning steps are reused); keys are regenerated in the new project (old signing keys are not carried over, sessions become invalid, consistent with the v2 note).
- **Automatic restore drill:** once a year (v2) → quarterly automatic verification (restore in testcontainers + integrity queries + an RPO/RTO measurement report). Envelope-encrypted storage of signing keys in the backup (v2) is kept.

**Acceptance criteria:** the restore drill from an incremental chain passes; after `--as-project`, connection hygiene and the RLS matrix are green on the new project; the drill report contains the RPO/RTO numbers.

### Phase 7: v0.2 features

#### A) Research findings

- **Play Integrity 1.5.0 (August 2025) / 1.6.0 (November 2025):** new **remediation dialog** codes (`GET_INTEGRITY`, `GET_STRONG_INTEGRITY`) and `IntegrityManager.showDialog`; users can fix device integrity problems from inside the app; the old `showDialog` in the token response is deprecated; minimum Android API 23 for Standard and Classic requests. [K28]
- **SMS pumping / AIT:** provider-side signals such as Twilio Advanced SMS Pumping Protection have matured; Qala's country list + number/IP limit + daily quota checks (v2) are the right layers, and a provider signal adapter should be added. [K29]
- **Sync engines (2026):** TanStack DB, ElectricSQL and Zero focus on read-path sync; PowerSync supports offline writes. None of them fits Qala's RLS-first model out of the box; an adapter/research item (Y35). [K30]
- **PostgreSQL Anonymizer 2.0 (January 2025):** dynamic masking, static masking, anonymous dumps, masking views; a ready building block for anonymized branch/export (PostgreSQL License). [K31]
- **pgroll:** expand/contract automation with versioned schema views, automatic backfill, instant rollback; inspiration for `qala db push --plan` (the tool is Go; Qala's planner is written natively in Rust). [K24]

#### B) Corrections to the v2 design

- **D14, attestation:** the Play Integrity adapter of `AttestationVerifier` brings the standard request + remediation dialog codes into the SDK; the monitor → enforce mode transition (v2) is kept; a note on minimum API 23 is added to the SDK documentation. The App Attest/DeviceCheck side did not change. [K28]
- **D15, messaging AIT hardening:** an optional provider fraud signal (e.g. the Twilio Verify risk score) is added to the `Messenger` SMS adapters; the country list + number/IP limit + daily quota (v2) are kept; a number prefix/range blocklist is added to the console. The signal is not a "reject" but an input to the risk score (the qala-abuse decision model). [K29]

#### C) New features

##### Y31: Crypto-shredding + DSAR (KVKK/GDPR) · Phase 7 · v0.2 · L

The "per-user key deletion" deferred in v2 becomes concrete. Key hierarchy: project KEK (envelope-encrypted, existing) → **user DEK** (optional; "user-scoped" is chosen when marking a column `Encrypted<T>`). `qala user forget <id>` / `POST /v1/auth/user/forget` (Y5 step-up required): the user DEK and the blind index salt are destroyed → all encrypted columns and blind indexes become unreadable; a deletion/anonymization policy for plaintext columns is defined separately (per column in the console). The audit trail remains as a tombstone (the event, not the content).

**DSAR export:** `POST /v1/auth/user/export` → an async job (qala-jobs) that scans all tables linked to the user from the schema cache (FK graph + `user_id` column flag), a JSON bundle + signed URL (7 days). Rate limit: 1 per user per day.

**Acceptance criteria:** after forget, the user's encrypted data cannot be read in a database dump (dump test); the export bundle covers all user tables in the RLS matrix; DEK destruction is atomic through the outbox and safe under crash injection.

##### Y32: Anonymized branch and export · Phase 7 · v0.2 · M

`qala project branch --anonymize` (an extension of the v2 branch): after the `CREATE DATABASE ... TEMPLATE` copy, masking rules are applied, using built-in masking functions (email, name, phone, address fakers) or PostgreSQL Anonymizer rules if the extension is present. `qala project export --anonymize` uses the same rules. Scheduled refresh (cron: "refresh the staging branch every night") and branch TTL + quota (disk) are added. Use cases: CI test data, staging, analytics; no real PII is copied. [K31]

**Acceptance criteria:** no real values remain in masked columns of an anonymized branch (sample test); masking rules are reproducible with a deterministic seed; outbox cleanup runs when the branch TTL ends.

##### Y33: Zero-downtime migration planner · v0.3+ (deferred) · L

`qala db push --plan` produces an **expand/contract plan** from the schema diff (the pgroll approach): a versioned view for each breaking change (the N-1 app keeps working with the old view), an automatic backfill job (qala-jobs, batch size and time limit), a lock analysis lint (steps that require `ACCESS EXCLUSIVE` are flagged clearly and an alternative is suggested), a rollback window. `--apply` sends the plan through the user migration path (advisory lock, lock_timeout, expand/contract and N-1 compatibility already existed in v2; this feature extends it to **user schemas** too). [K24]

**Acceptance criteria:** in a column rename scenario the N-1 binary + N schema test passes without downtime; the backfill respects the time limit on 1M rows; the `--dry-run` output of the plan is human-approved.

##### Y34: Read replicas · Phase 8 · v0.3 · L

Deferred in v2; a concrete plan with PG 19 `WAIT FOR LSN`: a separate read-only sqlx pool (`ReadPool`, `SELECT` only, `ReadOnlyTx` at the type level), an LSN token after writes (`pg_current_wal_lsn()` → `X-Qala-LSN` to the client), a read request waits for read-your-writes with `WAIT FOR LSN <token> TIMEOUT '2s'` and falls back to the primary on timeout. Deliberately stale reads with `Prefer: max-staleness=<s>`; routing only for anon/service GETs. doctor: monitoring of replica lag and slot accumulation. The replica address per cluster lives in meta; on/off per project. [K1]

**Acceptance criteria:** a write-then-read test is consistent on the replica (LSN wait); if the replica goes down, traffic shifts to the primary and the error rate does not rise; a write attempt from `ReadOnlyTx` does not compile.

##### Y35: Offline sync research · Phase 8 · v0.3 · research

Decision gate (no code): a built-in "shape subscription" protocol on top of Qala's `change_log` cursor (Y21) + replay API, or an Electric/PowerSync adapter? Criteria: RLS correctness (privileges per shape), conflict policy (server wins / LWW / custom WASM hook), mobile RAM, delivery guarantee. WAL-based realtime (the WALRUS pattern) is evaluated in the same research; PG 19's automatic `wal_level` upgrade has lowered its cost. Output: a v0.3 design note + prototype. [K26, K30]

### Rejected / deferred suggestions (with rationale)

| Suggestion | Decision | Rationale |
|---|---|---|
| GraphQL in the core (async-graphql / pg_graphql) | Rejected | A new parser attack surface + the RLS correctness matrix would double; a custom endpoint WASM plugin (Y26) covers the same need inside the sandbox |
| io_uring runtime (monoio/glommio) | Rejected | Breaks compatibility with the tokio ecosystem (sqlx, axum, wasmtime); PG 18/19 AIO already delivers the gain on the DB side |
| HTTP/3 (quinn/h3) | Deferred | Proxy/CDN support and complexity; SSE (Y22) solves the mobile network problem more cheaply |
| Valkey realtime fan-out | Rejected (v2 confirmed) | NOTIFY reaches all nodes; PG 19 improved multi-channel scaling [K1] |
| SAML SSO in the core | Rejected | The OIDC bridge (Y6) + external JWKS verification cover enterprise needs; anyone who needs SAML sets up a Keycloak/Authentik bridge |
| OpenFGA/SpiceDB (ReBAC) | Deferred | Teams + `auth.is_member()`/`auth.has_role()` (v2) are enough; a separate service adds operational burden |
| Citus / sharding | Rejected | Cross-cluster placement (v2, v0.3) solves the same scaling problem in an operationally simpler way |
| MCP Tasks extension | Deferred | Experimental; moved to an extension with SEP-2663; long jobs are handled with qala-jobs + tools that return a job id [K16] |
| FIDO CXP implementation | Watching | Still a draft; until the ecosystem settles, the passkey recovery flow (v2) is enough [K22] |
| Full Supabase compatibility mode | Deferred (v2 confirmed) | Gradual compatibility through PostgREST parity (Y7, D8); full compatibility is a separate maintenance burden |
| Process isolation by default | Rejected | The < 25 MB idle RAM target is preserved; isolation is optional (Y27), recommended in the untrusted multi-tenant profile |
| `fastauth` / `rullst-auth` (DeepSeek 4) | Rejected | Putting young crates on the auth path goes against the design |
| RLS generation with `casbin` / `oso` (DeepSeek 18) | Rejected | RLS must stay the single source of truth |
| Cross-node rate limit state with `DashMap` (DeepSeek 9) | Rejected | It is in-process; sharing goes through Postgres via `RateStore` |

### Decisions on the other suggestions (30 November 2026)

DeepSeek numbers follow the order in the original report. Number 15 (WASM hardening) is in the "WASM plugins" section.

| Suggestion | Decision | Condition or rationale |
| --- | --- | --- |
| 1. Edition 2024 | Adopted | Version table |
| 1. `tower-http 0.7` | Not adopted | axum 0.8.9 requires the `0.6` series |
| 2. Request body validation | Adopted (`garde`) | Fixed-shape bodies only |
| 11. MCP tool details | Adopted with changes | 5 s limit; a separate `p_<id>_sql` connection instead of the `anon` role |
| 13. `broadcast` + `DashMap` | Not adopted | Batched reads and a bounded `mpsc` are enough; measured in the Phase 5 load test |
| 14. Retries and timeouts in storage | Adopted with changes | `object_store` `RetryConfig`; no `tower` layer |
| 17. Second encryption algorithm | Not adopted | A version byte and a per-key usage limit instead |
| 19. IP / country libraries | Partly adopted | `maxminddb` + DB-IP Lite; tree crate later |
| 20. Notification center | Deferred (v0.3+) | Can be built from existing parts |
| 21. Retention and archiving | Deferred (v0.3+) | Deletes user data; separate design |
| 23. `qala chaos` | Not adopted | Disconnect and latency tests live in the test infrastructure |
| D10. `doctor` checks | Adopted | PG 19 views and the MD5 warning |
| D11. uuidv7 | Adopted with changes | Except the realtime ticket |
| D14. Attestation | Adopted (v0.2) | SDK work |
| D15. SMS fraud signal | Adopted (v0.2) | Off by default |
| CDN cache rules | Adopted with changes | Deletion also triggers a purge |
| Passkey conditional UI | Adopted (Phase 4) | SDK |

## Roadmap

Irreversible decisions in Phase 0, the API key and auth rate limit in Phase 1; Rust-specific parts (WASM plugins, the pgrx extension) at the very end.

| Phase | Scope | Acceptance criteria | v2.3 additions |
| --- | --- | --- | --- |
| 0. Foundation | Workspace, `qala-settings` (typed settings + versioned store), `qala-types` (newtypes, `Ident`, `RoleName`, `VerifiedClaims`, `Secret`, `ApiError`), meta DB, role model + provisioning, `TenantPool` + global budget + `ScopedTx`, outbox + reconciler, migration runner skeleton, first version of `qala doctor`, `/health` + `/ready`, CI pipeline | Crash injection: 0 orphan databases; connection hygiene and migration escape tests pass; there is no path to the database outside `ScopedTx` | D1, D2, D4, D10, D11; Y2 recycle bin; edition 2024, `garde` |
| 1. Auth | Argon2 + semaphore, JWT (`iss` / `aud` / `kid` / `tv`), refresh + grace, OTP + POST confirmation, cookies + CSRF, **minimum API key + auth rate limit**, developer inbox, bot protection for auth endpoints (signed token + PoW + email limit) | 100 parallel sign-ins do not exceed the RAM ceiling; 2 parallel requests with the same refresh token do not cause a logout | D3; Y3 session / device API |
| 2. Data API | `qala-query` + fuzzing, schema cache, zero-copy JSON, `FORCE` RLS + `WITH CHECK`, column privileges, view / partition / RPC rules, unfiltered write block, SQLSTATE mapping, security auditor | RLS test matrix fully green; escape tests negative; the fuzzer finds no panic or injection in 1 hour | D7, D8; FK lint, Y7 aggregates, Y8 full-text search |
| 3. Rate limiting + keys | governor rule layer, quota leasing, scoped `sk_`, CORS, trusted proxies, retention scheduler | In the load test, database write rate < requests / 100; correct 429 headers | Y13–Y16 |
| 4. SDK + console v1 | ts-rs types, `@qala/js`, Management API + separate Qala Console v1 (settings forms generated from the schema), read-only SQL console, Forms module + spam box + CAPTCHA adapters, `qala project export` | A sample site connects with fewer than 10 lines of code; data is equal after export → import; the free SQL escape test passes. **First open-source release (v0.1).** | D6, D13; Y11, Y17, Y18; free SQL role, passkey conditional UI |
| 5. Realtime + Storage | Ticket, LISTEN refcount, batched reads, `change_log`, backpressure; object\_store adapters, atomic quota, GC, file processing pipeline, Postgres job queue | 1,000 subscribers / 1 event → as many queries as there are groups; a slow client does not bloat memory; no orphan blobs left | D12; Y21, Y25; CDN purge rules, storage retries / timeouts |
| 6. Rust-specific extensions | WASM plugins (manifest + permission approval), the `qala` pgrx extension + pure SQL fallback, ClamAV, OAuth, TOTP MFA, webhooks (SSRF-protected), PITR drill, multiple nodes | RPO / RTO targets measured in a drill; imports, files, environment variables and network access outside the manifest are rejected; exceeding fuel, time or memory stops the plugin; `qala.query()` does not accept raw SQL | D5, D9; v0.2: Y6, Y27, Y29, Y30 |
| 7. v0.2 | The v0.2 features in the v2.1 table below | Supabase import criterion (below) | Y5, Y9, Y10, Y19, Y22–Y24, Y28, Y31, Y32; D14, D15 |
| 8. v0.3+ | Deferred items | — | Y1, Y4, Y12, Y20, Y26, Y33–Y35, cross-cluster placement, plugin registry, notification center, retention / archiving |

Distribution of the v2.1 additions across phases:

| Feature | Phase |
| --- | --- |
| Cron and queues (user API) | 3 |
| Passkeys, OpenAPI document, MCP server (read tools), `qala backup` / `restore` / `update` | 4 (v0.1) |
| Native Apple / Google sign-in | 6 (together with OAuth) |
| MCP write tools, messaging, mobile attestation, teams, encrypted columns, firewall, `db pull / diff / push`, branch, import | 7 (v0.2) |

Phase 7 acceptance criteria: users of a sample project imported from Supabase can sign in without changing their passwords; encrypted columns cannot be read in a database dump; sending stops when the SMS quota is exceeded.

Added to the v0.2 acceptance criteria: vector search guarantees k results under RLS; the dump cannot be read after forget; no PII remains in an anonymized branch.

Flow: the Phase 0 code is written first; the next phase starts once it runs and is approved.

Realistic expectation: development in Rust takes a long time; in return, the most critical v2 rules (single DB gate, budget permit, project match, role names) are protected by the compiler.

Inputs to the v2 revision: Gemini's "Qala: Architecture Review and Overlooked Critical Points" and Qwen's "Qala: Comprehensive Architecture Audit and Durable Solutions (v2)" reviews (17 November 2026).

## Quick wins (first sprint)

1. `deny.toml`: ban rules for wasmtime ≥ 48.0.7, rmcp ≥ 2.1.0; `cargo deny check advisories` required in CI. [K10, K14]
2. Workspace TLS discipline: ring provider + a check that `cargo tree -i aws-lc-rs` is empty. [K9]
3. Migration to sqlx 0.9.1 + jsonwebtoken 10.x `rust_crypto`; regenerate `.sqlx/`. [K7, K8]
4. Test matrix on PG 19 (pgrx 0.20.x is ready). [K1, K13]
5. The `COPY (FORMAT JSON, FORCE_ARRAY)` path on PG 19. [K5]
6. Single round trip upsert/idempotency path with `ON CONFLICT DO SELECT`. [K1]
7. `If-None-Match` conditional write on storage completion + a crash injection point. [K25]

## Sources

### Competitor analysis and v2 reviews

- [UpGuard: Everything Everywhere — Systemic Data Exposure in Supabase Apps](https://www.upguard.com/blog/everything-everywhere-systemic-data-exposure-in-supabase-apps)
- [BleepingComputer: Misconfigured Supabase apps expose data in over 16,000 databases](https://bleepingcomputer.com/news/security/misconfigured-supabase-apps-expose-data-in-over-16-000-databases)
- [GuardLayer: Supabase security breaches (CVE-2025-48757)](https://www.guardlayer.io/blog/supabase-security-breaches)
- [Supabase Docs: Self-Hosting with Docker](https://supabase.com/docs/guides/hosting/docker)
- [DreamHost: Supabase or plain Postgres (container count)](https://www.dreamhost.com/guides/supabase/supabase-or-plain-postgres/)
- [supabase-js issue #1581: self-host / cloud feature gap](https://github.com/supabase/supabase-js/issues/1581)
- [Learn with Hasan: Self-host Supabase SMTP problem](https://learnwithhasan.com/guide/self-host-supabase/)
- [adhdecode: Supabase rate limiting](https://adhdecode.com/articles/supabase/supabase-rate-limiting-api/)
- [Zuplo: Per-user rate limiting for Supabase](https://www.zuplo.com/blog/2023/01/09/per-user-rate-limit-for-supabase)
- [PocketBase vs Supabase: Architectural Trade-offs](https://news.lavx.hu/article/pocketbase-vs-supabase-architectural-trade-offs-in-backend-as-a-service)
- [OpenTechHub: PocketBase profile](https://www.opentechhub.io/pocketbase/)
- [RapidDev: Appwrite vs Supabase 2026](https://www.rapidevelopers.com/md/vs/appwrite-vs-supabase)
- [CheckThat: Appwrite alternatives](https://checkthat.ai/brands/appwrite/alternatives)

Inputs to the v2 revision: Gemini's "Qala: Architecture Review and Overlooked Critical Points" and Qwen's "Qala: Comprehensive Architecture Audit and Durable Solutions (v2)" reviews (17 November 2026).

### v2.3 research (Qwen)

- **K1**: PostgreSQL 19 Released! (19 November 2026): https://www.postgresql.org/about/news/postgresql-19-released-3449/
- **K2**: PostgreSQL 19 Release Notes: https://www.postgresql.org/docs/19/release-19.html ; CYBERTEC summary: https://www.cybertec-postgresql.com/en/postgresql-19/
- **K3**: PostgreSQL 18 Released! (25 September 2025): https://www.postgresql.org/about/news/postgresql-18-released-3142/
- **K4**: Xata, "Postgres 18 Features: Async I/O, UUIDv7, OAuth and More": https://xata.io/blog/going-down-the-rabbit-hole-of-postgres-18-features
- **K5**: PG 19 COPY documentation (FORMAT JSON, FORCE_ARRAY): https://www.postgresql.org/docs/current/sql-copy.html
- **K6**: Neon, "PostgreSQL 19 JSON COPY TO": https://neon.com/postgresql/postgresql-19/json-copy-to
- **K7**: sqlx release history (0.9.0 May 2026, 0.9.1 November 2026) and TLS features: https://lib.rs/crates/sqlx
- **K8**: jsonwebtoken CHANGELOG (10.0.0, 2025-09-29; backend selection): https://github.com/Keats/jsonwebtoken/blob/master/CHANGELOG.md
- **K9**: rustls provider documentation (aws-lc-rs cmake dependency): https://docs.diesel.rs/main/rustls/index.html ; aws-lc-rs no_std discussion: https://github.com/aws/aws-lc-rs/issues/190
- **K10**: Wasmtime sandbox escapes (CVE-2026-115889/115893, October 2026): https://thehackernews.com/2026/10/two-critical-wasmtime-flaws-could-let.html ; fixed versions: https://aviatrix.ai/threat-research-center/two-critical-wasmtime-flaws-sandbox-escape-cve-2026-115889-cve-2026-115893/
- **K11**: Wasmtime LTS policy (every 12th release, 24 months): https://bytecodealliance.org/articles/wasmtime-lts ; https://docs.wasmtime.dev/stability-release.html
- **K12**: WASI 0.3 (11 June 2026): https://bytecodealliance.org/articles/WASI-0.3 ; https://wasi.dev/releases/wasi-p3
- **K13**: pgrx releases (0.20.1, final PG 19 support): https://github.com/tcdi/pgx/releases
- **K14**: CVE-2026-64684 (rmcp < 2.1.0, header leak on redirect): https://nvd.nist.gov/vuln/detail/CVE-2026-64684 ; GHSA-9g45-5xwm-f3wc: https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-9g45-5xwm-f3wc
- **K15**: MCP 2026-07-28 specification (stateless core): https://blog.modelcontextprotocol.io/posts/2026-07-28/ ; changelog: https://modelcontextprotocol.io/specification/2026-07-28/changelog
- **K16**: MCP 2025-11-25 (Tasks, OAuth, extensions): https://workos.com/blog/mcp-2025-11-25-spec-update ; SEP-2663 Tasks extension: https://modelcontextprotocol.io/seps/2663-tasks-extension
- **K17**: Official Rust MCP SDK (rmcp, 2026-07-28 + backward compatibility): https://github.com/modelcontextprotocol/rust-sdk
- **K18**: pgvector (0.8.0 iterative index scans): https://github.com/pgvector/pgvector
- **K19**: Crunchy Data, "Hybrid Search Patterns with Postgres and pgvector" (July 2026): https://www.crunchydata.com/blog/hybrid-vector-search
- **K20**: PostgREST CHANGELOG (v14 versioning) and v12 aggregate documentation: https://github.com/PostgREST/postgrest/blob/main/CHANGELOG.md ; https://docs.postgrest.org/en/v12/references/api/tables_views.html
- **K21**: DBSC in Chrome 146 (April 2026): https://www.helpnetsecurity.com/2026/04/10/google-chrome-device-bound-session-credentials/ ; production experience (August 2026): https://scotthelme.co.uk/everything-i-learned-shipping-device-bound-session-credentials/
- **K22**: FIDO Credential Exchange drafts (October 2024): https://mjtsai.com/blog/2024/10/16/passkeys-credential-exchange/
- **K23**: webauthn-rs (October 2026 release): https://crates.io/crates/webauthn-rs ; passkey-rs (1Password, WebAuthn L3): https://github.com/1Password/passkey-rs
- **K24**: pgroll (zero-downtime migrations): https://github.com/xataio/pgroll ; https://xata.io/open-source/pgroll
- **K25**: Cloudflare R2 conditional operations (atomic If-Match/If-None-Match): https://developers.cloudflare.com/r2/api/s3/conditional-operations/
- **K26**: Supabase WALRUS: https://github.com/supabase/walrus ; Realtime architecture: https://supabase.com/docs/guides/realtime/architecture
- **K27**: Standard Webhooks specification: https://www.standardwebhooks.com/ ; https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md
- **K28**: Play Integrity API library release notes (1.5.0/1.6.0): https://developer.android.com/google/play/integrity/reference/com/google/android/play/core/release-notes
- **K29**: Twilio Advanced SMS Pumping Protection: https://help.twilio.com/articles/55716554034075 ; AIT analysis (November 2026): https://www.zafeconnect.com/blog/sms-pumping-artificially-inflated-traffic
- **K30**: Local-first sync comparison (September 2026): https://kanopylabs.com/blog/tanstack-db-vs-electricsql-vs-zero-sync ; PowerSync + Supabase: https://powersync.com/blog/offline-first-apps-made-simple-supabase-powersync
- **K31**: PostgreSQL Anonymizer 2.0 (January 2025): https://www.postgresql.org/about/news/postgresql-anonymizer-20-better-faster-safer-2993/
- **K32**: HypoPG + pg_qualstats index advisor (September 2026): https://www.integrationplumbers.io/resources/postgresql-index-advisor-hypopg-pg-qualstats
- **K33**: ALTCHA and Sentinel: https://altcha.org/docs/ ; https://altcha.org/docs/sentinel/
- **K34**: tus-rs: https://github.com/sagikazarmark/tus-rs ; fileloft-axum (April 2026): https://crates.io/crates/fileloft-axum/0.3.0
- **K35**: PostgreSQL 14 EOL (November 2026, last release 14.25): https://pgpedia.info/postgresql-versions/postgresql-14.html
- **K36**: axum 0.8.9 (2026): https://ftp.rpmfind.net/linux/RPM/epel/10.3/aarch64/Packages/r/rust-axum+tower-log-devel-0.8.9-1.el10_3.noarch.html
