# Qala: Project Audit Report

> Historical document: the workspace has since moved from the `qala/` subfolder to the repository root (this
> report was `DENETIM-RAPORU.md`, and `docs/plan-faz0.md` is now `docs/roadmap.md`), so the paths and layout below
> reflect the repository as it was on the audit date.

Date: 8 December 2026 · Scope: the whole `qala/` repository (code, tests, migrations, CI, deploy, docs)

## What this repository does

Qala is a single-binary, open source backend platform running on PostgreSQL (similar to Supabase). Each project
lives in its own database (`p_<id>`) with its own roles (`p_<id>_anon`, `_user`, `_service` …). It is currently
in Phase 0: types, the meta database, encrypted project secrets, per-project connection pools, the connection
budget and project provisioning/deletion are written; the HTTP API and CLI commands do not exist yet.

**Assumed load:** today, a single developer and the tests. The design's target: a few hundred projects on one
PostgreSQL cluster, each with many concurrent users. Findings were assessed against this target.

Read: all Rust source (~3,300 lines), integration tests, `migrations/meta`, `Cargo.toml`/`Cargo.lock`,
`deny.toml`, CI, `deploy/`, `scripts/`, `README.md`, `docs/plan-faz0.md`, and the architecture, workspace, type
safety, multi-tenancy, operations, Phase 0 and roadmap sections of `docs/design.md`.

Status column: **Fixed** = fixed in code/docs during this audit. **Open** = waiting for a decision or work.

---

## Fix immediately

### 1. `auth.uid()` fails on anonymous and service requests (Fixed)
(`crates/qala-tenant/src/provision.rs`, the Provisioning SQL in `docs/design.md`)

- **What it is:** the SQL function RLS policies use to ask "who is the user making this request?".
- **Problem:** on anonymous and service requests the claim value is written as empty text (`''`). The function
  first cast `''::jsonb`; PostgreSQL treats that as an error (22P02). Every policy containing `auth.uid()` that
  applies to anonymous users (e.g. `USING (is_public OR auth.uid() = owner)`) would have returned 400 "invalid
  value" instead of an empty result. The comment in the code (`ctx.rs`) said "returns NULL", so that was the
  intent. The tests only tried signed-in users.
- **Fix:** `nullif` was moved before the cast:
  `(nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid`.
  The same bug was fixed in the design document and the test policy too. New test: `auth.uid()` returns NULL in
  anon and service transactions (`tests/src/provision.rs`).
- **If skipped:** every anonymous request reading public data would have failed.

### 2. The connection budget did not limit open connections (Fixed)
(`crates/qala-db/src/registry.rs`, `pool.rs`)

- **What it is:** the budget is the number of connections all projects may use at once (derived from
  `max_connections`).
- **Problem:** the budget counted only transactions running at that moment. Each project pool keeps idle
  connections open for 60 s. If 300 projects each make a request within a short time, ~300 idle connections
  appear; the cluster limit (e.g. 100) is exceeded and new connections get "too many connections" (53300). The
  design's own target (a few hundred projects) exceeds this. The code had noted it as a "known gap".
- **Fix:** a cap on the number of open pools in the registry was added (`RegistryConfig::max_pools`). Total open
  connections are at most `max_pools × max_connections_per_pool`. When the cap is full, a new project closes the
  pool that has been unused the longest and is held by nobody; if there is no such pool, `Busy` (503 +
  Retry-After). Recommended value: `budget / max_connections_per_pool`. New test:
  `pool_cap_evicts_oldest_idle_or_rejects`. The decision was written into the "pools and budget in Rust" table of
  `docs/design.md`.
- **Limit (deliberate):** the first requests arriving at the same moment may exceed the cap by a few pools; the
  code has a `shortcut:` note.
- **If skipped:** as the number of projects grew, random projects would fail to get connections.

---

## Should be fixed

### 3. Provisioning/deletion did not check the result of the final state transition (Fixed)
(`crates/qala-tenant/src/provision.rs`, `finish`)

- **What it is:** `provision` moves a project `provisioning → active`, and `deprovision` moves it
  `deleting → deleted`.
- **Problem:** even when the transition returned "unchanged", the function reported success and logged "project
  ready". If a project was marked for deletion while provisioning was running, the operation would create the
  roles and database and say "success"; an orphaned database could remain.
- **Fix:** if no transition happens, a `WrongState` error with the current state is returned.
- **If skipped:** once the outbox worker arrives, false "success" records and orphaned resources.

### 4. Meta APIs used only by tests that bypassed the state machine (Fixed)
(`crates/qala-db/src/meta.rs`)

- **Problem:** `set_project_status` (could write any state over any state, e.g. `deleted → active`) and
  `put_login_secret` were never used in production code; only tests called them. They left a door in the
  production API that broke through the state machine.
- **Fix:** removed; the tests do the same with raw SQL in test support (`TestMeta::set_status`, `put_secret`).
  Only the conditional `transition_status` remains in production.

### 5. Empty skeleton crates and modules (Fixed)

- **Problem:** the `qala-query`, `qala-settings`, `qala-jobs` and `qala-doctor` crates and the
  `qala-db::schema_cache` and `qala-tenant::{user_migration, system_migration, lifecycle}` modules were empty.
  The unused dependency warning had been silenced for them (`unused_dependencies = "allow"`); that also hid real
  unnecessary dependencies: `qala-db → qala-query` and `qala-server → qala-db/tenant/types/...` were never used.
- **Fix:** the empty crates and modules were removed, the dependency edges and `Cargo.lock` cleaned up, and the
  setting that silenced the warning removed. Crates will be added together with their first code (noted in the
  README and plan-faz0).
- **If skipped:** empty crates on every build, a misleading dependency graph, hidden warnings.

### 6. The design document existed in two copies (Fixed)

- **Problem:** `Qala Rust Varyantı — Proje Tasarımı.md` (162 KB) in the parent folder and `qala/docs/design.md`
  were byte-for-byte identical; one in git, one outside it. The first fix would have made them diverge.
- **Fix:** the copy in the parent folder was deleted; the single source is `qala/docs/design.md` (in git).

### 7. Role/database races during concurrent provisioning were not caught (Fixed)
(`provision.rs`, `UNIQUE_VIOLATION`)

- **Problem:** if two provisioning runs do `CREATE ROLE`/`CREATE DATABASE` at the same time, the second gets
  23505 on the catalog index; the code only treated 42710/42P04 as "already exists". The comment claimed to cover
  this case.
- **Fix:** 23505 is also treated as "already exists"; the operation continues where it left off.

### 8. The Docker development image did not contain the pinned toolchain (Fixed)
(`deploy/dev.Dockerfile`)

- **Problem:** the image was `rust:1-bookworm` (the stable release of the day), while the project is pinned to
  1.100.0 by `rust-toolchain.toml`. Once the versions diverge, every `scripts/cargo.ps1` run (a `--rm`
  container) downloads the toolchain from scratch, and the musl target/clippy end up installed on the wrong
  toolchain.
- **Fix:** `FROM rust:1.100.0-bookworm`. When upgrading the toolchain, both places must change together.
- **Note:** the image must be rebuilt for the change: `docker build -t qala-dev -f deploy/dev.Dockerfile deploy`.

---

## Nice to have

### 9. Small unused code (Partly fixed)
- Removed: `DEFAULT_IDLE_AFTER`, `PoolRegistry::meta()`, `TenantPool::connections()` (never called anywhere).
- Kept: `Ctx::with_request_id` (will be used once the server starts generating a `RequestId`; one line).

### 10. Documentation drift (Fixed)
- The README said "no real code has been written yet" → the current state and a folder table were written.
- The old root path in `plan-faz0.md` (`C:\ismat\0Prog\…`) → `C:\0ismat\Project\Advanced_Db\qala`.
- The license list in `design.md` did not match `deny.toml` (MPL-2.0) → the real list was written; MPL-2.0 will
  come with webauthn-rs.
- `--wait` was missing from the compose command in `tests/src/lib.rs`.

3 smaller observations were left out of the report (e.g. the `AdminRoles` constructor not being in the
restricted-constructor scan; no risk, since it only generates names).

---

## System design: assessment and recommendations

Strengths (keep these):
- A single door to the database (`ScopedTx`), sealed role states (`Anon/Authed/Service`), project matching
  checked in two places, transaction-local `set_config`, hygiene checks on connections returned to the pool.
- Envelope encryption: the AAD is bound to the project id and key version; a row copied to another project does
  not decrypt.
- Provisioning is rerunnable and tested with a non-superuser management role; the password reaches the server
  only as a SCRAM verifier.
- The error type does not leak internal details to the client; tests run on a real PostgreSQL 19.

Next design work (Open, in priority order):
1. **An `evict_idle` task** at server startup (`qala-server`). The cap now provides safety, but if idle pools are
   not closed the cap fills up needlessly.
2. **Master key loading and rotation.** Right now `open_login_password` accepts only the single loaded key
   version; during rotation, old rows give `UnknownMasterKey`. Rotation needs a command that loads the old and
   new keys together and rewraps the DEKs.
3. **An outbox worker (`qala-jobs`)** should run provisioning/deletion from one place with a single replica; that
   closes the race in finding 3 at the root.
4. **Unknown project ids** go to meta on every request (no cache); to be handled at the rate limiting stage.
5. **CI has never run** (no remote repository). After the first push, verify that `ci.yml` really passes.

---

## Folder layout (after this audit)

```
Advanced_Db/
├── DENETIM-RAPORU.md          # this report
└── qala/                      # git repository
    ├── Cargo.toml  Cargo.lock  rust-toolchain.toml  rustfmt.toml  deny.toml
    ├── README.md  LICENSE  .gitignore  .gitattributes  .cargo/config.toml
    ├── .github/workflows/ci.yml
    ├── crates/
    │   ├── qala-types/        # newtypes, Ident, roles, claims, ApiError; no IO
    │   ├── qala-db/           # meta DB, envelope encryption, TenantPool, budget, ScopedTx, PoolRegistry
    │   ├── qala-tenant/       # provisioning / deletion, SCRAM verifier
    │   ├── qala-server/       # axum router (/health, /ready)
    │   └── qala-cli/          # the `qala` binary
    ├── migrations/{meta,tenant}/
    ├── tests/                 # qala-it: PG 19 integration tests
    ├── deploy/                # dev.Dockerfile, compose.yaml
    ├── scripts/cargo.ps1
    └── docs/                  # design.md (single source), plan-faz0.md
```

Rule: a crate is added only when its code is written; the target layout from the design lives in the "Cargo
workspace layout" section of `docs/design.md`.

---

**Verdict:** The foundation is solid and well tested; after the fixes all tests pass on a local PG 19. Two
serious problems (the `auth.uid()` bug, unbounded open connections) were fixed; next up are the `evict_idle`
task and master key rotation.

**Lean:** −4 empty crates, −17 empty modules, −1 duplicate document (162 KB), −7 unused internal dependency
edges, ~−60 lines of dead code; 0 new external dependencies.

**Verification (8 December 2026, without Docker, local install):**
- Rust 1.100.0 (`x86_64-pc-windows-msvc`, Visual Studio Build Tools 2026) + local PostgreSQL 19.0.
- `cargo fmt --all --check` clean; `cargo clippy --workspace --all-targets --locked -- -D warnings` clean
  (the hand-updated `Cargo.lock` was accepted with `--locked`).
- `cargo test --workspace --locked` → **46 tests passed, 0 failed**, including the new tests
  (`auth.uid()` anon/service NULL, `pool_cap_evicts_oldest_idle_or_rejects`).
- The old `auth.uid()` expression was tried directly in psql: with an empty claim it gives
  `invalid input syntax for type json`; the new expression returns NULL.
- After the tests no project database/role remained in the local cluster; only the test management role
  `qala_mgmt_test` (deliberately) remains.
- Running locally: `$env:DATABASE_URL = "postgres://postgres:<password>@localhost:5432/postgres"; cargo test --workspace`.

**Not checked:**
- The Docker-based flow (`deploy/dev.Dockerfile`, `scripts/cargo.ps1`, `compose.yaml`) was not run, since this
  machine has no Docker; it was not verified that the `rust:1.100.0-bookworm` tag can be pulled.
- `cargo deny check` was not run (cargo-deny is not installed).
- The Phase 1–7 module details of `docs/design.md` (auth, data API, realtime, storage, plugins) were read only at
  heading level; they were not audited since they have no code yet.
- The GitHub Actions pipeline was not verified, since it has never run.
