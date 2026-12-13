//! Test project setup. A subset of the designed provisioning that is enough for tests;
//! the real provisioning lives in `qala-tenant`.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use qala_db::{
    Budget, MasterKeys, MetaDb, PgSslMode, ProjectStatus, SealedSecret, TenantConnectOptions,
    TenantPool, envelope,
};
use qala_types::ProjectId;
use qala_types::secret::SecretString;
use sqlx::postgres::PgConnectOptions;
// Names are generated inside the test (p_<number>), they are not user input.
use sqlx::{AssertSqlSafe, Connection, PgConnection};

/// `None` when `DATABASE_URL` (superuser) is unset: database tests are skipped.
pub fn admin_options() -> Option<PgConnectOptions> {
    let url = std::env::var("DATABASE_URL").ok()?;
    Some(url.parse().expect("invalid DATABASE_URL"))
}

/// Returns from the test when `DATABASE_URL` is unset.
macro_rules! admin_or_skip {
    () => {
        match $crate::support::admin_options() {
            Some(a) => a,
            None => {
                eprintln!("DATABASE_URL not set, test skipped");
                return;
            }
        }
    };
}
pub(crate) use admin_or_skip;

/// The management role from the design: not a superuser; CREATEROLE + CREATEDB + BYPASSRLS +
/// `pg_signal_backend`. Cluster-wide; set up once per process (idempotent).
pub const MGMT_ROLE: &str = "qala_mgmt_test";

pub async fn mgmt_options(admin: &PgConnectOptions) -> PgConnectOptions {
    static READY: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    READY
        .get_or_init(|| async {
            let mut c = PgConnection::connect_with(admin).await.unwrap();
            sqlx::raw_sql(AssertSqlSafe(format!(
                "DO $$ BEGIN
                     CREATE ROLE {MGMT_ROLE};
                 EXCEPTION WHEN duplicate_object THEN NULL;
                 END $$;
                 ALTER ROLE {MGMT_ROLE} LOGIN NOSUPERUSER CREATEROLE CREATEDB BYPASSRLS
                     PASSWORD '{MGMT_ROLE}';
                 GRANT pg_signal_backend TO {MGMT_ROLE};"
            )))
            .execute(&mut c)
            .await
            .unwrap();
            c.close().await.unwrap();
        })
        .await;
    admin.clone().username(MGMT_ROLE).password(MGMT_ROLE)
}

/// A project ID that does not collide across parallel tests.
pub fn next_project_id() -> ProjectId {
    static NEXT: AtomicI64 = AtomicI64::new(0);
    if NEXT.load(Ordering::Relaxed) == 0 {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        let _ = NEXT.compare_exchange(
            0,
            seed % 1_000_000_000_000,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
    ProjectId::new(NEXT.fetch_add(1, Ordering::Relaxed)).unwrap()
}

#[derive(Debug)]
pub struct TestProject {
    pub id: ProjectId,
    admin: PgConnectOptions,
    password: String,
}

impl TestProject {
    /// Roles (login, anon, user, service), the database and the RLS-protected `public.notes` table.
    pub async fn create(admin: &PgConnectOptions) -> Self {
        let id = next_project_id();
        let p = format!("p_{}", id.get());
        let password = format!("pw{}", id.get());
        let mut c = PgConnection::connect_with(admin).await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "CREATE ROLE {p}_login LOGIN NOINHERIT CONNECTION LIMIT 10 PASSWORD '{password}';
             CREATE ROLE {p}_anon NOLOGIN;
             CREATE ROLE {p}_user NOLOGIN;
             CREATE ROLE {p}_service NOLOGIN BYPASSRLS;
             GRANT {p}_anon, {p}_user, {p}_service TO {p}_login;"
        )))
        .execute(&mut c)
        .await
        .unwrap();
        // CREATE DATABASE cannot run inside a transaction block: separate statement
        sqlx::raw_sql(AssertSqlSafe(format!(
            "CREATE DATABASE {p} TEMPLATE template0 ENCODING 'UTF8'"
        )))
        .execute(&mut c)
        .await
        .unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "REVOKE CONNECT, TEMP ON DATABASE {p} FROM PUBLIC;
             GRANT CONNECT ON DATABASE {p} TO {p}_login;"
        )))
        .execute(&mut c)
        .await
        .unwrap();

        let mut db = PgConnection::connect_with(&admin.clone().database(&p))
            .await
            .unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC;
             CREATE TABLE public.notes (
                 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
                 owner uuid NOT NULL,
                 body text
             );
             ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
             ALTER TABLE public.notes FORCE ROW LEVEL SECURITY;
             CREATE POLICY own ON public.notes TO {p}_user
               USING (owner = (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid)
               WITH CHECK (owner = (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid);
             GRANT USAGE ON SCHEMA public TO {p}_anon, {p}_user, {p}_service;
             GRANT SELECT ON public.notes TO {p}_anon;
             GRANT SELECT, INSERT ON public.notes TO {p}_user;
             GRANT SELECT, INSERT, DELETE ON public.notes TO {p}_service;"
        )))
        .execute(&mut db)
        .await
        .unwrap();

        Self {
            id,
            admin: admin.clone(),
            password,
        }
    }

    pub fn name(&self) -> String {
        format!("p_{}", self.id.get())
    }

    pub fn password(&self) -> SecretString {
        SecretString::from(self.password.clone())
    }

    pub fn connect_options(&self, max_connections: u32) -> TenantConnectOptions {
        TenantConnectOptions {
            host: self.admin.get_host().to_owned(),
            port: self.admin.get_port(),
            ssl_mode: PgSslMode::Disable,
            password: SecretString::from(self.password.clone()),
            max_connections,
        }
    }

    pub fn pool(&self, max_connections: u32, budget: Budget) -> TenantPool {
        TenantPool::connect_lazy(self.id, &self.connect_options(max_connections), budget)
    }

    /// Superuser connection to the project database (for test data).
    pub async fn admin_db(&self) -> PgConnection {
        PgConnection::connect_with(&self.admin.clone().database(&self.name()))
            .await
            .unwrap()
    }

    /// Raw login connection options (`p_<id>_login`, to the given database).
    pub fn login_options(&self, database: &str) -> PgConnectOptions {
        PgConnectOptions::new_without_pgpass()
            .host(self.admin.get_host())
            .port(self.admin.get_port())
            .ssl_mode(PgSslMode::Disable)
            .username(&format!("{}_login", self.name()))
            .password(&self.password)
            .database(database)
    }

    pub async fn cleanup(self) {
        let p = self.name();
        let mut c = PgConnection::connect_with(&self.admin).await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {p} WITH (FORCE)"
        )))
        .execute(&mut c)
        .await
        .unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "DROP ROLE IF EXISTS {p}_login, {p}_anon, {p}_user, {p}_service"
        )))
        .execute(&mut c)
        .await
        .unwrap();
    }
}

/// A separate, migrated meta database per test.
#[derive(Debug)]
pub struct TestMeta {
    pub db: MetaDb,
    name: String,
    admin: PgConnectOptions,
}

impl TestMeta {
    pub async fn create(admin: &PgConnectOptions) -> Self {
        let name = format!("qala_meta_t{}", next_project_id().get());
        let mut c = PgConnection::connect_with(admin).await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut c)
            .await
            .unwrap();
        let db = MetaDb::connect_lazy(admin.clone().database(&name), 2);
        db.migrate().await.unwrap();
        Self {
            db,
            name,
            admin: admin.clone(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Registers the project in meta by ID; with `master`, also encrypts and stores the login
    /// password.
    pub async fn register(
        &self,
        p: &TestProject,
        status: ProjectStatus,
        master: Option<&MasterKeys>,
    ) {
        self.register_id(p.id, status).await;
        if let Some(m) = master {
            let sealed = envelope::seal_login_password(m, p.id, &p.password()).unwrap();
            self.put_secret(p.id, &sealed).await;
        }
    }

    /// Writes the status directly (bypasses the state machine; test setup only).
    pub async fn set_status(&self, id: ProjectId, status: ProjectStatus) {
        let mut c = self.conn().await;
        sqlx::query("UPDATE projects SET status = $2 WHERE id = $1")
            .bind(id.get())
            .bind(status.as_str())
            .execute(&mut c)
            .await
            .unwrap();
        c.close().await.unwrap();
    }

    /// Writes the login secret, overwriting any existing one.
    pub async fn put_secret(&self, id: ProjectId, s: &SealedSecret) {
        let mut c = self.conn().await;
        sqlx::query(
            "INSERT INTO project_secrets (project_id, master_key_id, wrapped_dek, login_password)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (project_id) DO UPDATE SET master_key_id = excluded.master_key_id,
                 wrapped_dek = excluded.wrapped_dek, login_password = excluded.login_password",
        )
        .bind(id.get())
        .bind(s.master_key_id)
        .bind(&s.wrapped_dek)
        .bind(&s.ciphertext)
        .execute(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
    }

    pub async fn conn(&self) -> PgConnection {
        PgConnection::connect_with(&self.admin.clone().database(&self.name))
            .await
            .unwrap()
    }

    /// Meta row only (with an explicit ID so parallel tests do not collide).
    pub async fn register_id(&self, id: ProjectId, status: ProjectStatus) {
        let mut c = PgConnection::connect_with(&self.admin.clone().database(&self.name))
            .await
            .unwrap();
        sqlx::query("INSERT INTO projects (id, slug, status) VALUES ($1, $2, $3)")
            .bind(id.get())
            .bind(format!("t{}", id.get()))
            .bind(status.as_str())
            .execute(&mut c)
            .await
            .unwrap();
        c.close().await.unwrap();
    }

    pub async fn cleanup(self) {
        self.db.close().await;
        let mut c = PgConnection::connect_with(&self.admin).await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.name
        )))
        .execute(&mut c)
        .await
        .unwrap();
    }
}
