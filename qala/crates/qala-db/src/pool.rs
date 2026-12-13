//! Proje başına bağlantı havuzu. Ham bağlantı dışarı verilmez; tek kapı [`TenantPool::begin`].

use std::time::Duration;

use qala_types::secret::{ExposeSecret, SecretString};
use qala_types::{ProjectId, ProjectRoles};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

use crate::budget::Budget;
use crate::ctx::{Ctx, RoleState};
use crate::error::DbError;
use crate::scoped_tx::ScopedTx;

/// Her transaction başında tek turda, hepsi transaction'a yerel (`is_local = true`):
/// commit / rollback ile kendiliğinden geri alınır.
const SETUP_SQL: &str = "SELECT \
    set_config('role', $1, true), \
    set_config('request.jwt.claims', $2, true), \
    set_config('search_path', 'public, auth, storage', true), \
    set_config('statement_timeout', '8s', true), \
    set_config('lock_timeout', '2s', true), \
    set_config('application_name', $3, true)";

/// Havuza dönen bağlantı temiz mi: rol oturumu açan role eşit, claim'ler boş.
/// Kirliyse bağlantı kapatılır (bedeli: bırakma başına bir tur).
const HYGIENE_SQL: &str = "SELECT current_user = session_user \
    AND coalesce(current_setting('request.jwt.claims', true), '') = ''";

/// Proje veritabanına bağlanma bilgileri. Şifre meta DB'de zarf şifreli durur.
#[derive(Debug, Clone)]
pub struct TenantConnectOptions {
    pub host: String,
    pub port: u16,
    pub ssl_mode: PgSslMode,
    /// `p_<id>_login` şifresi.
    pub password: SecretString,
    /// `p_<id>_login` rolünün `CONNECTION LIMIT` değerini aşmamalı (varsayılan 10).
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
    /// Bağlantılar ilk kullanımda açılır.
    pub fn connect_lazy(project: ProjectId, opts: &TenantConnectOptions, budget: Budget) -> Self {
        let roles = ProjectRoles::for_project(project);
        // new_without_pgpass: PGHOST / PGUSER / .pgpass gibi ortam ayarları karışmaz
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
                        tracing::warn!("kirli bağlantı havuza dönmeden kapatıldı");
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

    /// Veritabanına tek kapı: transaction açar, bütçe izni alır, rolü ve claim'leri ayarlar.
    pub async fn begin<S: RoleState>(&self, ctx: &Ctx<S>) -> Result<ScopedTx, DbError> {
        if ctx.project() != self.project {
            return Err(DbError::ProjectMismatch {
                ctx: ctx.project(),
                pool: self.project,
            });
        }
        // Önce projenin kendi havuzu: dolu bir projenin bekleyenleri ortak bütçeyi tutmaz.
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

    /// Havuzu kapatır; açık transaction'lar bitince bağlantılar kapanır.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Bağlantı hijyeni testi için: havuzdan ham bir bağlantı alıp
    /// `(current_user, request.jwt.claims)` döner. Yalnızca `test-probe` özelliğiyle derlenir.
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
