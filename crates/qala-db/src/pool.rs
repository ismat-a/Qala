//! Per-project connection pool. Raw connections are never handed out; the only entry point is
//! [`TenantPool::begin`].

use std::time::Duration;

use qala_types::secret::{ExposeSecret, SecretString};
use qala_types::{ProjectId, ProjectRoles};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

use crate::budget::Budget;
use crate::ctx::{Ctx, RoleState};
use crate::error::DbError;
use crate::scoped_tx::ScopedTx;

/// Run in one round trip at the start of each transaction, all transaction-local
/// (`is_local = true`): undone automatically on commit / rollback.
const SETUP_SQL: &str = "SELECT \
    set_config('role', $1, true), \
    set_config('request.jwt.claims', $2, true), \
    set_config('search_path', 'public, auth, storage', true), \
    set_config('statement_timeout', '8s', true), \
    set_config('lock_timeout', '2s', true), \
    set_config('application_name', $3, true)";

/// Whether a connection returning to the pool is clean: the role equals the session role and the
/// claims are empty. A dirty connection is closed (cost: one round trip per release).
const HYGIENE_SQL: &str = "SELECT current_user = session_user \
    AND coalesce(current_setting('request.jwt.claims', true), '') = ''";

/// Connection details for the project database. The password is envelope-encrypted in the meta
/// DB.
#[derive(Debug, Clone)]
pub struct TenantConnectOptions {
    pub host: String,
    pub port: u16,
    pub ssl_mode: PgSslMode,
    /// Password of `p_<id>_login`.
    pub password: SecretString,
    /// Must not exceed the `CONNECTION LIMIT` of the `p_<id>_login` role (default 10).
    pub max_connections: u32,
}

#[derive(Debug, Clone)]
pub struct TenantPool {
    project: ProjectId,
    roles: ProjectRoles,
    pool: PgPool,
    budget: Budget,
}

impl TenantPool {
    /// Connections are opened on first use.
    pub fn connect_lazy(project: ProjectId, opts: &TenantConnectOptions, budget: Budget) -> Self {
        let roles = ProjectRoles::for_project(project);
        // new_without_pgpass: environment settings such as PGHOST / PGUSER / .pgpass are ignored
        let connect = PgConnectOptions::new_without_pgpass()
            .host(&opts.host)
            .port(opts.port)
            .ssl_mode(opts.ssl_mode)
            .username(roles.login().as_str())
            .password(opts.password.expose_secret())
            .database(&format!("p_{}", project.get()))
            .application_name("qala");

        let pool = PgPoolOptions::new()
            .max_connections(opts.max_connections)
            .min_connections(0)
            .acquire_timeout(Duration::from_secs(1))
            .idle_timeout(Some(Duration::from_secs(60)))
            .test_before_acquire(false)
            .after_release(|conn, _meta| {
                Box::pin(async move {
                    let clean: bool = sqlx::query_scalar(HYGIENE_SQL)
                        .fetch_one(&mut *conn)
                        .await?;
                    if !clean {
                        tracing::warn!("dirty connection closed before returning to the pool");
                    }
                    Ok(clean)
                })
            })
            .connect_lazy_with(connect);

        Self {
            project,
            roles,
            pool,
            budget,
        }
    }

    /// The single entry point to the database: opens a transaction, takes a budget permit, sets
    /// the role and claims.
    pub async fn begin<S: RoleState>(&self, ctx: &Ctx<S>) -> Result<ScopedTx, DbError> {
        if ctx.project() != self.project {
            return Err(DbError::ProjectMismatch {
                ctx: ctx.project(),
                pool: self.project,
            });
        }
        // The project's own pool first: waiters of a busy project do not hold the shared budget.
        let mut tx = self.pool.begin().await?;
        let permit = self.budget.acquire().await?;
        let app_name = match ctx.request_id() {
            Some(id) => format!("qala:{id}"),
            None => "qala".to_owned(),
        };
        sqlx::query(SETUP_SQL)
            .bind(ctx.state().role(&self.roles).as_str())
            .bind(ctx.state().claims_json().unwrap_or_default())
            .bind(app_name)
            .execute(&mut *tx)
            .await?;
        Ok(ScopedTx::new(tx, permit))
    }

    pub fn project(&self) -> ProjectId {
        self.project
    }

    /// Closes the pool; connections close once open transactions finish.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// For the connection hygiene test: takes a raw connection from the pool and returns
    /// `(current_user, request.jwt.claims)`. Only compiled with the `test-probe` feature.
    #[cfg(feature = "test-probe")]
    pub async fn probe_idle(&self) -> Result<(String, String), DbError> {
        let mut conn = self.pool.acquire().await?;
        Ok(sqlx::query_as(
            "SELECT current_user::text, coalesce(current_setting('request.jwt.claims', true), '')",
        )
        .fetch_one(&mut *conn)
        .await?)
    }
}
