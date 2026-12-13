# Development

## Repository layout

| Path | Purpose |
| --- | --- |
| `crates/qala-types` | Newtypes, `Ident`, `RoleName`, `VerifiedClaims`, secret wrappers, `ApiError`; no IO |
| `crates/qala-query` | Data API query string parser (`Select`, `Filter`, `Op`); pure, no `sqlx` |
| `crates/qala-settings` | Typed server settings with defaults and bounds (`QALA_DB_BUDGET`, `QALA_POOL_CONNECTIONS`) |
| `crates/qala-db` | Meta DB, envelope encryption, `TenantPool`, connection budget, `ScopedTx`, `PoolRegistry`, exposed tables, REST queries (SQL from the `qala-query` AST) |
| `crates/qala-tenant` | Role and database provisioning / deletion, tenant migrations, backup, project copies, vector setup |
| `crates/qala-jobs` | Outbox worker (`SKIP LOCKED`, leases, dead-letter) and single-leader reconciler |
| `crates/qala-auth` | Argon2id passwords, EdDSA JWT (ring), `pk` / `sk` API keys and scanner, sign-up / sign-in, TOTP, sessions |
| `crates/qala-oauth` | OAuth 2.0 / OIDC providers (GitHub, Google, generic OIDC) with PKCE |
| `crates/qala-webauthn` | Passkey (WebAuthn) registration and sign-in verification |
| `crates/qala-forms` | Public forms: field validation, proof of work, content checks |
| `crates/qala-plugins` | WASM plugins: manifest, sandbox, hook and endpoint protocol |
| `crates/qala-webhooks` | Standard Webhooks signing, SSRF-protected https client, delivery worker |
| `crates/qala-server` | axum router and handlers (auth, Data API, Storage, realtime, MCP, admin panel in `admin/`) |
| `crates/qala-doctor` | Preflight checks: admin role privileges, server version, TLS, settings |
| `crates/qala-cli` | The `qala` binary |
| `tests/` (`qala-it`) | PostgreSQL 19 integration tests |
| `migrations/meta`, `migrations/tenant` | Meta and tenant SQL migrations |
| `sdk/js` | TypeScript client `@qala/client` |
| `examples/` | Example sites (`notes`: a single HTML file) |
| `deploy/`, `scripts/` | Docker development environment, production `Dockerfile` and `Caddyfile`, `cargo.ps1` |
| `docs/` | Design (`design.md`, the single source of truth), roadmap and feature documents |

Dependency direction: `qala-types` ← `qala-query` ← `qala-db` ← feature crates ← `qala-server` ← `qala-cli`.
`qala-query` (query string parser) has no `sqlx`; `qala-settings` (typed settings) is pure; `qala-doctor`
(preflight checks) is used only by `qala-cli`. Other crates in the design are added together with their first code;
no empty skeletons are kept.

Files under `migrations/meta` are checked by sqlx with a checksum: never edit a migration that has been released; add a new
one instead. Tenant migrations are tracked by version and must stay re-runnable (`IF NOT EXISTS`).

## Building natively

Requirements: the Rust toolchain from `rust-toolchain.toml` and PostgreSQL 19 with pgvector for the integration tests.

```sh
cargo build --workspace
cargo lint                     # clippy -D warnings (alias in .cargo/config.toml)
cargo fmt --all -- --check
export DATABASE_URL=postgres://postgres:<password>@localhost:5432/postgres
cargo test --workspace
```

The JS SDK: `cd sdk/js && npm test`, type check with `npx -p typescript@6.0.2 tsc -p .`.

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and every pull request: formatting, clippy, all tests against
PostgreSQL 19 + pgvector, `qala secrets scan .` (no secret keys in the repository), a check that `aws-lc-rs` is not in the
dependency tree, `cargo-deny`, and the SDK tests and type check.

## Releases

1. Set the new version in `Cargo.toml` (`[workspace.package] version`), run `cargo update -w`, and add a section with
   the same version to `CHANGELOG.md` (`## <version> (<date>)`).
2. Merge that change to `main` with CI green.
3. Tag the merge commit and push the tag: `git tag -a v<version> -m "Qala <version>" && git push origin v<version>`.

`.github/workflows/release.yml` then builds the static binary, checks that `qala --version` matches the tag, and
creates the GitHub release with `qala-x86_64-linux-musl`, its `.sha256` file and the CHANGELOG section as notes. A tag
with a `-` (for example `v0.1.0-alpha`) is marked as a pre-release. To rebuild the files of an existing release, run
the workflow by hand with the tag.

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
