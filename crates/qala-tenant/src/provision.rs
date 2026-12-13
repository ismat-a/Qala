//! Project roles and database ("Provisioning SQL").
//!
//! Every step can be re-run: after a crash, the same `provision` call finishes from where it
//! stopped and brings half-created roles to the attributes in the design. The outbox worker
//! (`qala-jobs`) triggers the run.
//!
//! The admin connection is not a superuser (CREATEROLE + CREATEDB + BYPASSRLS,
//! `pg_signal_backend`). It is opened with `search_path = pg_catalog`.
//!
//! Deliberate deviations from the design (Phase 0):
//! - `p_<id>_sql` is `NOLOGIN` for now: where its password is stored, and `SandboxTx`, come in
//!   Phase 4. A `LOGIN` role without a password could get in through a `pg_hba` `trust` line.
//! - Status `provisioning` → `active`: the tenant migration runner (`warming`) does not exist yet.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use qala_db::{DbError, MasterKeys, MetaDb, ProjectStatus, envelope};
use qala_types::secret::{ExposeSecret, SecretString};
use qala_types::{AdminRoles, ProjectId, ProjectRoles, RoleName};
use ring::rand::{SecureRandom, SystemRandom};
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, Connection, PgConnection};

use crate::error::TenantError;
use crate::migrations::{Placeholders, TENANT_MIGRATIONS, TenantMigration, latest_version};
use crate::scram;

const DUPLICATE_OBJECT: &str = "42710";
const DUPLICATE_DATABASE: &str = "42P04";
/// Two concurrent `CREATE ROLE/DATABASE`: the second gets this code from the catalog index.
const UNIQUE_VIOLATION: &str = "23505";
/// Maximum duration of a user migration (same as `transaction_timeout` in the role settings).
pub const MIGRATION_TIMEOUT: Duration = Duration::from_secs(4 * 60);

#[derive(Debug, Clone)]
pub struct Provisioner {
    /// Admin role; connects to the maintenance database (e.g. `postgres`).
    pub(crate) admin: PgConnectOptions,
    pub(crate) meta: MetaDb,
    master: Arc<MasterKeys>,
    migration_timeout: Duration,
}

/// A project's eight roles and their attributes from the design.
struct Roles {
    p: ProjectRoles,
    a: AdminRoles,
}

impl Roles {
    fn new(id: ProjectId) -> Self {
        Self {
            p: ProjectRoles::for_project(id),
            a: AdminRoles::for_project(id),
        }
    }

    /// (role, `CREATE/ALTER ROLE` attributes)
    fn spec(&self) -> [(&RoleName, &'static str); 8] {
        [
            (
                self.p.login(),
                "LOGIN NOINHERIT CONNECTION LIMIT 10 NOBYPASSRLS",
            ),
            (
                self.p.sql(),
                "NOLOGIN NOINHERIT CONNECTION LIMIT 2 NOBYPASSRLS",
            ),
            (
                self.a.migrator(),
                "NOLOGIN NOINHERIT CONNECTION LIMIT 1 NOBYPASSRLS",
            ),
            (self.a.system(), "NOLOGIN NOBYPASSRLS"),
            (self.a.owner(), "NOLOGIN NOBYPASSRLS"),
            (self.p.anon(), "NOLOGIN NOBYPASSRLS"),
            (self.p.user(), "NOLOGIN NOBYPASSRLS"),
            (self.p.service(), "NOLOGIN BYPASSRLS"),
        ]
    }
}

/// `p_<id>`; contains only digits, but is still written quoted.
fn db_ident(id: ProjectId) -> String {
    format!("\"p_{}\"", id.get())
}

pub(crate) fn db_name(id: ProjectId) -> String {
    format!("p_{}", id.get())
}

fn is_code(e: &sqlx::Error, code: &str) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| c == code)
}

/// Safe quoting inside a literal (single quotes are doubled).
pub(crate) fn quote_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], TenantError> {
    let mut b = [0u8; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| TenantError::Rng)?;
    Ok(b)
}

impl Provisioner {
    pub fn new(admin: PgConnectOptions, meta: MetaDb, master: Arc<MasterKeys>) -> Self {
        Self {
            admin: admin.options([("search_path", "pg_catalog")]),
            meta,
            master,
            migration_timeout: MIGRATION_TIMEOUT,
        }
    }

    /// Migration time limit (tests shorten it to see the timeout without waiting).
    pub fn with_migration_timeout(mut self, timeout: Duration) -> Self {
        self.migration_timeout = timeout;
        self
    }

    /// Moves the project from `provisioning` to `active`. Does nothing if it is `active`.
    pub async fn provision(&self, id: ProjectId) -> Result<(), TenantError> {
        match self.status(id).await? {
            ProjectStatus::Provisioning => {}
            ProjectStatus::Active => return Ok(()),
            status => {
                return Err(TenantError::WrongState {
                    project: id,
                    status,
                });
            }
        }
        let roles = Roles::new(id);
        let password = self.login_password(id).await?;

        let mut c = PgConnection::connect_with(&self.admin).await?;
        ensure_roles(&mut c, &roles, &password).await?;
        ensure_database(&mut c, id, &roles).await?;
        c.close().await?;

        let mut db = PgConnection::connect_with(&self.admin.clone().database(&db_name(id))).await?;
        init_database(&mut db, &roles).await?;
        apply_tenant_migrations(&mut db, &roles).await?;
        db.close().await?;
        self.meta.set_schema_version(id, latest_version()).await?;

        self.finish(id, ProjectStatus::Provisioning, ProjectStatus::Active)
            .await?;
        tracing::info!(project = %id, "project ready");
        Ok(())
    }

    /// Brings the project to the latest tenant migration version (design, "Tenant migration
    /// runner"): refreshes the base objects (`init_database`), applies missing versions in order
    /// and writes `schema_version` in meta. Meanwhile the project is `warming` (no new pool is
    /// opened, the API returns 503 + Retry-After); it returns to `active` even on error, because
    /// the old schema keeps working (N-1). Takes the same lock as `db push` and can be re-run.
    /// Returns the number of versions applied.
    ///
    /// In the background the outbox worker runs it (the `migrate` job; the reconciler adds it
    /// for projects that fall behind); no inline migration happens on the first request.
    pub async fn migrate(&self, id: ProjectId) -> Result<usize, TenantError> {
        let status = self.status(id).await?;
        if !matches!(status, ProjectStatus::Active | ProjectStatus::Warming) {
            return Err(TenantError::WrongState {
                project: id,
                status,
            });
        }
        let lock = self.meta.migration_lock(id).await?;
        let result = async {
            self.meta
                .transition_status(id, &[ProjectStatus::Active], ProjectStatus::Warming)
                .await?;
            let applied = self.apply_system(id).await;
            self.meta
                .transition_status(id, &[ProjectStatus::Warming], ProjectStatus::Active)
                .await?;
            applied
        }
        .await;
        lock.close().await?;
        if let Ok(n) = result {
            tracing::info!(
                project = %id,
                applied = n,
                version = latest_version(),
                "project up to date"
            );
        }
        result
    }

    /// Same as `migrate`; its old name (`qala project upgrade`).
    pub async fn upgrade(&self, id: ProjectId) -> Result<(), TenantError> {
        self.migrate(id).await.map(|_| ())
    }

    async fn apply_system(&self, id: ProjectId) -> Result<usize, TenantError> {
        let roles = Roles::new(id);
        let mut db = PgConnection::connect_with(&self.admin.clone().database(&db_name(id))).await?;
        init_database(&mut db, &roles).await?;
        let n = apply_tenant_migrations(&mut db, &roles).await?;
        db.close().await?;
        self.meta.set_schema_version(id, latest_version()).await?;
        Ok(n)
    }

    /// Drops the database and roles of a project in `deleting` status and sets it to `deleted`.
    /// Does nothing if it is `deleted`.
    ///
    /// The caller first closes the project pool on every node (`PoolRegistry::evict`);
    /// `DROP DATABASE ... WITH (FORCE)` terminates the remaining sessions (needs
    /// `pg_signal_backend`).
    pub async fn deprovision(&self, id: ProjectId) -> Result<(), TenantError> {
        match self.status(id).await? {
            ProjectStatus::Deleting => {}
            ProjectStatus::Deleted => return Ok(()),
            status => {
                return Err(TenantError::WrongState {
                    project: id,
                    status,
                });
            }
        }
        let roles = Roles::new(id);
        let names: Vec<String> = roles.spec().iter().map(|(r, _)| r.to_string()).collect();

        let mut c = PgConnection::connect_with(&self.admin).await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            db_ident(id)
        )))
        .execute(&mut c)
        .await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "DROP ROLE IF EXISTS {}",
            names.join(", ")
        )))
        .execute(&mut c)
        .await?;
        c.close().await?;

        self.meta.delete_login_secret(id).await?;
        self.finish(id, ProjectStatus::Deleting, ProjectStatus::Deleted)
            .await?;
        tracing::info!(project = %id, "project deleted");
        Ok(())
    }

    /// Runs the user's SQL (tables, policies, grants) as `p_<id>_owner` in a single transaction
    /// (`qala db push`). It does not run on the admin connection: the `migrator` role gets
    /// `LOGIN` briefly, and a separate connection runs the SQL with `SET ROLE owner`.
    /// `RESET ROLE` only returns to the unprivileged migrator. Versioned files go through
    /// [`Provisioner::migrate_user`].
    pub async fn run_user_sql(&self, id: ProjectId, sql: &str) -> Result<(), TenantError> {
        let mut m = self.open_migrator(id).await?;
        let result = async {
            let mut c = self.connect_migrator(&m).await?;
            self.timed(&mut m, apply_as_owner(&mut c, id, sql, None))
                .await?;
            c.close().await?;
            Ok(())
        }
        .await;
        m.close().await?;
        result
    }

    /// Locks the project's migrations (meta advisory lock) and gives the `migrator` role `LOGIN`
    /// with a one-time password. [`Migrator::close`] takes `LOGIN` away again; if the process
    /// dies first, the reconciler does it ([`Provisioner::close_stale_migrators`]).
    pub(crate) async fn open_migrator(&self, id: ProjectId) -> Result<Migrator, TenantError> {
        let status = self.status(id).await?;
        if status != ProjectStatus::Active {
            return Err(TenantError::WrongState {
                project: id,
                status,
            });
        }
        let lock = self.meta.migration_lock(id).await?;
        let role = AdminRoles::for_project(id).migrator().clone();
        let password = SecretString::from(URL_SAFE_NO_PAD.encode(random::<24>()?));
        let verifier = scram::verifier(
            password.expose_secret(),
            &random::<16>()?,
            scram::ITERATIONS,
        );

        let mut admin = PgConnection::connect_with(&self.admin).await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            // Session default: PostgreSQL cancels the migration if it takes over 4 minutes or waits
            // 30 s for a lock. While the CLI runs, the real limit is `migration_timeout` (user SQL
            // can change these settings). If the CLI dies, the reconciler ends the session.
            "ALTER ROLE {role} RESET ALL;
             ALTER ROLE {role} SET transaction_timeout = '4min';
             ALTER ROLE {role} SET lock_timeout = '30s';
             ALTER ROLE {role} LOGIN PASSWORD {};
             DO $$ BEGIN
               EXECUTE format('ALTER ROLE %I VALID UNTIL %L', '{}', now() + interval '5 minutes');
             END $$;",
            quote_literal(&verifier),
            role.as_str(),
        )))
        .execute(&mut admin)
        .await?;
        Ok(Migrator {
            id,
            admin,
            lock,
            role,
            password,
        })
    }

    pub(crate) async fn connect_migrator(&self, m: &Migrator) -> Result<PgConnection, TenantError> {
        let opts = self
            .admin
            .clone()
            .username(m.role.as_str())
            .password(m.password.expose_secret())
            .database(&db_name(m.id));
        Ok(PgConnection::connect_with(&opts).await?)
    }

    /// Runs one unit of user SQL under `migration_timeout`. User SQL can remove the session
    /// limits (`SET transaction_timeout = 0`); the real limit is here. On timeout the abandoned
    /// connection's work is terminated from the admin connection (the transaction rolls back).
    pub(crate) async fn timed<T>(
        &self,
        m: &mut Migrator,
        work: impl Future<Output = Result<T, TenantError>>,
    ) -> Result<T, TenantError> {
        match tokio::time::timeout(self.migration_timeout, work).await {
            Ok(r) => r,
            Err(_) => {
                terminate_sessions(&mut m.admin, &m.role).await?;
                Err(TenantError::MigrationTimeout)
            }
        }
    }

    /// Final status transition. If the status changed in the meantime (e.g. deletion started),
    /// success is not reported.
    async fn finish(
        &self,
        id: ProjectId,
        from: ProjectStatus,
        to: ProjectStatus,
    ) -> Result<(), TenantError> {
        if self.meta.transition_status(id, &[from], to).await? {
            return Ok(());
        }
        Err(TenantError::WrongState {
            project: id,
            status: self.status(id).await?,
        })
    }

    pub(crate) async fn status(&self, id: ProjectId) -> Result<ProjectStatus, TenantError> {
        self.meta
            .project_status(id)
            .await?
            .ok_or(TenantError::NotFound(id))
    }

    /// Written to meta first, then given to the role. If the secret already exists it is used:
    /// concurrent or repeated runs converge on the same password.
    async fn login_password(&self, id: ProjectId) -> Result<SecretString, TenantError> {
        let stored = self
            .meta
            .tenant_credentials(id)
            .await?
            .and_then(|c| c.secret);
        let sealed = match stored {
            Some(s) => s,
            None => {
                // ASCII (base64url): no SASLprep needed. 24 bytes = 192 bits.
                let candidate = SecretString::from(URL_SAFE_NO_PAD.encode(random::<24>()?));
                let sealed = envelope::seal_login_password(&self.master, id, &candidate)?;
                self.meta.insert_login_secret_if_absent(id, &sealed).await?;
                self.meta
                    .tenant_credentials(id)
                    .await?
                    .and_then(|c| c.secret)
                    .ok_or(DbError::Inconsistent(
                        "login secret missing after being written",
                    ))?
            }
        };
        Ok(envelope::open_login_password(&self.master, id, &sealed)?)
    }
}

async fn ensure_roles(
    c: &mut PgConnection,
    roles: &Roles,
    password: &SecretString,
) -> Result<(), TenantError> {
    let spec = roles.spec();
    let wanted: Vec<&str> = spec.iter().map(|(r, _)| r.as_str()).collect();
    let existing: Vec<String> =
        sqlx::query_scalar("SELECT rolname::text FROM pg_catalog.pg_roles WHERE rolname = ANY($1)")
            .bind(&wanted)
            .fetch_all(&mut *c)
            .await?;

    for (role, attrs) in &spec {
        if existing.iter().any(|e| e == role.as_str()) {
            continue;
        }
        let created = sqlx::raw_sql(AssertSqlSafe(format!("CREATE ROLE {role} {attrs}")))
            .execute(&mut *c)
            .await;
        match created {
            Ok(_) => {}
            // another run got in first
            Err(e) if is_code(&e, DUPLICATE_OBJECT) || is_code(&e, UNIQUE_VIOLATION) => {}
            Err(e) => return Err(e.into()),
        }
    }

    // Half-created or manually changed roles are brought back to the attributes in the design.
    // shortcut: login is a member of anon / user / service with SET; the project's own trigger
    // code can switch to service (BYPASSRLS) or change the claim during a request. The effect is
    // limited to the same project (the developer who writes that code already controls the
    // frontend); separate login roles come with sk_ keys.
    let verifier = scram::verifier(
        password.expose_secret(),
        &random::<16>()?,
        scram::ITERATIONS,
    );
    let p = &roles.p;
    let a = &roles.a;
    let mut sql = String::new();
    for (role, attrs) in &spec {
        sql.push_str(&format!("ALTER ROLE {role} WITH {attrs};\n"));
    }
    sql.push_str(&format!(
        "ALTER ROLE {} PASSWORD {};
         ALTER ROLE {} PASSWORD NULL;
         GRANT {}, {}, {} TO {};
         GRANT {} TO {} WITH INHERIT FALSE, SET TRUE;
         GRANT {}, {} TO CURRENT_USER WITH INHERIT TRUE, SET TRUE;",
        p.login(),
        quote_literal(&verifier),
        p.sql(),
        p.anon(),
        p.user(),
        p.service(),
        p.login(),
        a.owner(),
        a.migrator(),
        a.owner(),
        a.system(),
    ));
    sqlx::raw_sql(AssertSqlSafe(sql)).execute(&mut *c).await?;
    Ok(())
}

async fn ensure_database(
    c: &mut PgConnection,
    id: ProjectId,
    roles: &Roles,
) -> Result<(), TenantError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_database WHERE datname = $1)",
    )
    .bind(db_name(id))
    .fetch_one(&mut *c)
    .await?;
    let db = db_ident(id);
    if !exists {
        // Does not run in a transaction block: sent on its own. Nobody can connect until the
        // permissions are set (PUBLIC's default CONNECT right applies at creation time).
        // Locale is independent of the cluster: `lower()` with full Unicode mapping matches Rust's
        // `to_lowercase` (email uniqueness and the login counter see the same key; also on a
        // tr / az cluster).
        let created = sqlx::raw_sql(AssertSqlSafe(format!(
            "CREATE DATABASE {db} TEMPLATE template0 ENCODING 'UTF8'
             LOCALE_PROVIDER builtin BUILTIN_LOCALE 'PG_UNICODE_FAST' ALLOW_CONNECTIONS false"
        )))
        .execute(&mut *c)
        .await;
        match created {
            Ok(_) => {}
            Err(e) if is_code(&e, DUPLICATE_DATABASE) || is_code(&e, UNIQUE_VIOLATION) => {}
            Err(e) => return Err(e.into()),
        }
    }
    // shortcut: an old database with the same name (e.g. if meta was rebuilt) is reused without
    // checking that it belongs to this project; names get tied to a persistent install ID later.
    let (p, a) = (&roles.p, &roles.a);
    sqlx::raw_sql(AssertSqlSafe(format!(
        "REVOKE CONNECT, TEMP ON DATABASE {db} FROM PUBLIC;
         GRANT CONNECT ON DATABASE {db} TO {}, {}, {};
         GRANT CREATE ON DATABASE {db} TO {};
         ALTER DATABASE {db} ALLOW_CONNECTIONS true;",
        p.login(),
        p.sql(),
        a.migrator(),
        a.owner(),
    )))
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Inside `p_<id>`, a single transaction.
/// `lock_timeout` expired while waiting for a lock.
const LOCK_NOT_AVAILABLE: &str = "55P03";
/// Maximum attempts for one version on lock timeouts.
const LOCK_RETRIES: u32 = 3;

/// Applies, in order, the versions missing from `qala.schema_migrations`; returns how many were
/// applied.
async fn apply_tenant_migrations(
    db: &mut PgConnection,
    roles: &Roles,
) -> Result<usize, TenantError> {
    let applied: Vec<i32> = sqlx::query_scalar("SELECT version FROM qala.schema_migrations")
        .fetch_all(&mut *db)
        .await?;
    let (p, a) = (&roles.p, &roles.a);
    let names = [a.owner(), a.system(), p.anon(), p.user(), p.service()].map(|r| r.to_string());
    let ph = Placeholders {
        owner: &names[0],
        system: &names[1],
        anon: &names[2],
        user: &names[3],
        service: &names[4],
    };
    let mut n = 0;
    for m in TENANT_MIGRATIONS {
        if applied.contains(&m.version) {
            continue;
        }
        let sql = m.render(&ph);
        let mut attempt = 0;
        loop {
            match apply_one(db, a.system(), m, &sql).await {
                Err(e) if is_code(&e, LOCK_NOT_AVAILABLE) && attempt < LOCK_RETRIES => {
                    attempt += 1;
                    tracing::warn!(
                        version = m.version,
                        attempt,
                        "tenant migration waited for a lock, retrying"
                    );
                    tokio::time::sleep(Duration::from_secs(u64::from(attempt))).await;
                }
                r => break r?,
            }
        }
        n += 1;
    }
    Ok(n)
}

async fn apply_one(
    db: &mut PgConnection,
    system: &RoleName,
    m: &TenantMigration,
    sql: &str,
) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    // A long lock wait queues every request on the table behind it: wait briefly, then retry.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '5min';
         SET LOCAL ROLE {system}; SET LOCAL search_path = pg_catalog, pg_temp;"
    )))
    .execute(&mut *tx)
    .await?;
    sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO qala.schema_migrations (version, name) VALUES ($1, $2)")
        .bind(m.version)
        .bind(m.name)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

async fn init_database(db: &mut PgConnection, roles: &Roles) -> Result<(), TenantError> {
    let (p, a) = (&roles.p, &roles.a);
    let (owner, system) = (a.owner(), a.system());
    let readers = format!("{owner}, {}, {}, {}", p.anon(), p.user(), p.service());
    sqlx::raw_sql(AssertSqlSafe(format!(
        "BEGIN;
         ALTER SCHEMA public OWNER TO {owner};
         REVOKE CREATE ON SCHEMA public FROM PUBLIC;
         -- No IN SCHEMA: a per-schema REVOKE does not remove the global PUBLIC EXECUTE default
         ALTER DEFAULT PRIVILEGES FOR ROLE {owner} REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ALTER DEFAULT PRIVILEGES FOR ROLE {system} REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         CREATE SCHEMA IF NOT EXISTS auth AUTHORIZATION {system};
         CREATE SCHEMA IF NOT EXISTS storage AUTHORIZATION {system};
         CREATE SCHEMA IF NOT EXISTS qala AUTHORIZATION {system};
         GRANT USAGE ON SCHEMA auth TO {readers};
         SET LOCAL ROLE {system};
         -- Applied tenant migration versions (crates/qala-tenant/src/migrations.rs).
         CREATE TABLE IF NOT EXISTS qala.schema_migrations (
             version    integer PRIMARY KEY CHECK (version > 0),
             name       text NOT NULL,
             applied_at timestamptz NOT NULL DEFAULT now()
         );
         -- fail-closed: without a claim the result is NULL and the policy rejects.
         -- anon/service claims are written as '': nullif must come before the cast,
         -- ''::jsonb raises an error.
         CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid
         LANGUAGE sql STABLE PARALLEL SAFE
         SET search_path = pg_catalog, pg_temp AS $$
           SELECT (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid
         $$;
         GRANT EXECUTE ON FUNCTION auth.uid() TO {readers};

         -- Users. No FORCE: the owner is system, and the SECURITY DEFINER functions below must
         -- see all rows. Other roles reach the table only through their own row, minus the
         -- password hash.
         CREATE TABLE IF NOT EXISTS auth.users (
             id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
             email         text NOT NULL CHECK (length(email) BETWEEN 3 AND 254),
             password_hash text NOT NULL,
             token_version integer NOT NULL DEFAULT 0,
             created_at    timestamptz NOT NULL DEFAULT now()
         );
         CREATE UNIQUE INDEX IF NOT EXISTS users_email_key ON auth.users (lower(email));
         ALTER TABLE auth.users ENABLE ROW LEVEL SECURITY;
         DROP POLICY IF EXISTS self_read ON auth.users;
         CREATE POLICY self_read ON auth.users FOR SELECT TO {user} USING (id = auth.uid());
         GRANT SELECT (id, email, created_at) ON auth.users TO {user};

         -- Sign-up and sign-in are anonymous requests; anon reaches only these two functions,
         -- not the table.
         CREATE OR REPLACE FUNCTION auth.create_user(p_email text, p_password_hash text)
         RETURNS uuid LANGUAGE sql VOLATILE SECURITY DEFINER
         SET search_path = pg_catalog, pg_temp AS $$
           INSERT INTO auth.users (email, password_hash) VALUES (p_email, p_password_hash)
           RETURNING id
         $$;
         CREATE OR REPLACE FUNCTION auth.login_lookup(p_email text)
         RETURNS TABLE (user_id uuid, password_hash text, token_version integer)
         LANGUAGE sql STABLE SECURITY DEFINER
         SET search_path = pg_catalog, pg_temp AS $$
           SELECT u.id, u.password_hash, u.token_version FROM auth.users u
           WHERE lower(u.email) = lower(p_email)
         $$;
         -- Password change: if the old hash still matches, the new one is written and the
         -- version is bumped (one step).
         CREATE OR REPLACE FUNCTION auth.change_password(p_id uuid, p_old_hash text, p_new_hash text)
         RETURNS integer LANGUAGE sql VOLATILE SECURITY DEFINER
         SET search_path = pg_catalog, pg_temp AS $$
           UPDATE auth.users SET password_hash = p_new_hash, token_version = token_version + 1
           WHERE id = p_id AND password_hash = p_old_hash
           RETURNING token_version
         $$;
         -- Sign-out bumps the version; an access token whose `tv` does not match the current
         -- version is rejected.
         CREATE OR REPLACE FUNCTION auth.current_token_version(p_id uuid)
         RETURNS integer LANGUAGE sql STABLE SECURITY DEFINER
         SET search_path = pg_catalog, pg_temp AS $$
           SELECT token_version FROM auth.users WHERE id = p_id
         $$;
         CREATE OR REPLACE FUNCTION auth.bump_token_version(p_id uuid)
         RETURNS integer LANGUAGE sql VOLATILE SECURITY DEFINER
         SET search_path = pg_catalog, pg_temp AS $$
           UPDATE auth.users SET token_version = token_version + 1 WHERE id = p_id
           RETURNING token_version
         $$;
         GRANT EXECUTE ON FUNCTION auth.create_user(text, text), auth.login_lookup(text),
               auth.current_token_version(uuid), auth.bump_token_version(uuid),
               auth.change_password(uuid, text, text) TO {anon};
         COMMIT;",
        user = p.user(),
        anon = p.anon(),
    )))
    .execute(&mut *db)
    .await?;
    Ok(())
}

/// The `migrator` role while it can log in (see [`Provisioner::open_migrator`]).
pub(crate) struct Migrator {
    id: ProjectId,
    admin: PgConnection,
    /// Meta advisory lock; released when the connection closes.
    lock: PgConnection,
    role: RoleName,
    password: SecretString,
}

impl Migrator {
    /// The role is closed whatever the result of the work.
    pub(crate) async fn close(mut self) -> Result<(), TenantError> {
        let closed = close_role(&mut self.admin, &self.role).await;
        self.admin.close().await?;
        self.lock.close().await?;
        closed
    }
}

pub(crate) async fn terminate_sessions(
    admin: &mut PgConnection,
    role: &RoleName,
) -> Result<(), TenantError> {
    sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1")
        .bind(role.as_str())
        .execute(admin)
        .await?;
    Ok(())
}

pub(crate) async fn close_role(
    admin: &mut PgConnection,
    role: &RoleName,
) -> Result<(), TenantError> {
    sqlx::raw_sql(AssertSqlSafe(format!(
        "ALTER ROLE {role} NOLOGIN PASSWORD NULL VALID UNTIL 'infinity'"
    )))
    .execute(admin)
    .await?;
    Ok(())
}

/// A versioned file being recorded in `qala.user_migrations` together with its SQL.
pub(crate) struct Record<'a> {
    pub version: &'a str,
    pub name: &'a str,
    pub checksum: &'a str,
}

/// Runs `sql` as the project owner in one transaction, with its history entry (and the version
/// record for a versioned file) in the same transaction.
pub(crate) async fn apply_as_owner(
    c: &mut PgConnection,
    id: ProjectId,
    sql: &str,
    record: Option<Record<'_>>,
) -> Result<(), TenantError> {
    let owner = AdminRoles::for_project(id).owner().clone();
    let mut tx = c.begin().await?;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "SET LOCAL ROLE {owner}; SET LOCAL search_path = public;"
    )))
    .execute(&mut *tx)
    .await?;
    // User SQL: this connection's privileges are limited to migrator / owner. A COMMIT in the
    // file would end the transaction early; the linter (`qala db lint`) rejects it.
    sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
        .execute(&mut *tx)
        .await?;
    // History is in the same transaction: a copy (branch) rebuilds the schema from it. User SQL
    // may have changed the role; the record is still written with the owner's rights.
    sqlx::raw_sql(AssertSqlSafe(format!("SET LOCAL ROLE {owner}")))
        .execute(&mut *tx)
        .await?;
    let logged: bool =
        sqlx::query_scalar("SELECT to_regprocedure('qala.log_user_sql(text)') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await?;
    if logged {
        sqlx::query("SELECT qala.log_user_sql($1)")
            .bind(sql)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(r) = record {
        sqlx::query("SELECT qala.record_user_migration($1, $2, $3)")
            .bind(r.version)
            .bind(r.name)
            .bind(r.checksum)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_follows_design() {
        let r = Roles::new(ProjectId::new(42).unwrap());
        let names: Vec<&str> = r.spec().iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names.len(), 8);
        assert!(names.contains(&"p_42_migrator"));
        assert_eq!(db_ident(ProjectId::new(42).unwrap()), "\"p_42\"");
        assert_eq!(quote_literal("a'b"), "'a''b'");
    }
}
