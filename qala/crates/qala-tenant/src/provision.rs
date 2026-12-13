//! Proje rolleri ve veritabanı ("Provisioning SQL'i").
//!
//! Her adım yeniden çalıştırılabilir: çökme sonrası aynı `provision` çağrısı kaldığı yerden
//! tamamlar ve yarım kalmış rolleri tasarımdaki özelliklere getirir. Çalıştırmayı outbox
//! işçisi (`qala-jobs`) tetikler.
//!
//! Yönetim bağlantısı superuser değildir (CREATEROLE + CREATEDB + BYPASSRLS,
//! `pg_signal_backend`). `search_path = pg_catalog` ile açılır.
//!
//! Tasarımdan bilinçli sapmalar (Faz 0):
//! - `p_<id>_sql` şimdilik `NOLOGIN`: şifresinin saklanacağı yer ve `SandboxTx` Faz 4'te.
//!   Şifresiz `LOGIN` rol, `trust` satırı olan bir `pg_hba`'da girebilirdi.
//! - Durum `provisioning` → `active`: tenant migration runner (`warming`) henüz yok.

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
/// Aynı anda iki `CREATE ROLE/DATABASE`: ikincisi katalog indeksinde bu kodu alır.
const UNIQUE_VIOLATION: &str = "23505";
/// Kullanıcı migration'ının en uzun süresi (rol ayarındaki `transaction_timeout` ile aynı).
pub const MIGRATION_TIMEOUT: Duration = Duration::from_secs(4 * 60);

#[derive(Debug, Clone)]
pub struct Provisioner {
    /// Yönetim rolü; bakım veritabanına (ör. `postgres`) bağlanır.
    pub(crate) admin: PgConnectOptions,
    meta: MetaDb,
    master: Arc<MasterKeys>,
    migration_timeout: Duration,
}

/// Bir projenin sekiz rolü ve tasarımdaki özellikleri.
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

    /// (rol, `CREATE/ALTER ROLE` özellikleri)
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

/// `p_<id>`; yalnızca rakam içerir, yine de alıntılı yazılır.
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

/// Literal içine güvenli yazım (tek tırnak ikilenir).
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

    /// Migration süre sınırı (testler beklemeden görmek için kısaltır).
    pub fn with_migration_timeout(mut self, timeout: Duration) -> Self {
        self.migration_timeout = timeout;
        self
    }

    /// Projeyi `provisioning` durumundan `active`'e getirir. `active` ise hiçbir şey yapmaz.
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
        tracing::info!(project = %id, "proje hazır");
        Ok(())
    }

    /// Projeyi tenant migration'larının son sürümüne getirir (tasarım, "Tenant migration runner"):
    /// temel nesneleri (`init_database`) yeniler, eksik sürümleri sırayla uygular, meta'daki
    /// `schema_version`'ı yazar. Proje bu sırada `warming`'dir (yeni havuz açılmaz, API 503 +
    /// Retry-After); hata olsa da `active`'e döner, çünkü eski şema çalışmaya devam eder (N-1).
    /// `db push` ile aynı kilidi alır, tekrar çalıştırılabilir. Uygulanan sürüm sayısını döner.
    ///
    /// Arka planda outbox işçisi çalıştırır (`migrate` işi; uzlaştırıcı geride kalan projeler
    /// için ekler); ilk istekte satır içi migration yapılmaz.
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
            tracing::info!(project = %id, applied = n, version = latest_version(), "proje güncel");
        }
        result
    }

    /// `migrate` ile aynı; eski adı (`qala project upgrade`).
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

    /// `deleting` durumundaki projenin veritabanını ve rollerini siler, durumu `deleted` yapar.
    /// `deleted` ise hiçbir şey yapmaz.
    ///
    /// Çağıran önce tüm düğümlerde proje havuzunu kapatır (`PoolRegistry::evict`); kalan
    /// oturumları `DROP DATABASE ... WITH (FORCE)` sonlandırır (`pg_signal_backend` gerekir).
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
        tracing::info!(project = %id, "proje silindi");
        Ok(())
    }

    /// Kullanıcının SQL'ini (tablo, politika, grant) `p_<id>_owner` olarak tek transaction'da
    /// çalıştırır ("Kullanıcı migration'ları"). Yönetim bağlantısında çalışmaz: `migrator` rolü
    /// kısa süreliğine `LOGIN` yapılır, ayrı bağlantı `SET ROLE owner` ile SQL'i çalıştırır.
    /// `RESET ROLE` yalnızca yetkisiz migrator'a döner.
    // shortcut: linter ve sürüm kaydı yok; SQL olduğu gibi çalışır (`qala db push` sürümlü dosyalar gelince).
    pub async fn run_user_sql(&self, id: ProjectId, sql: &str) -> Result<(), TenantError> {
        let status = self.status(id).await?;
        if status != ProjectStatus::Active {
            return Err(TenantError::WrongState {
                project: id,
                status,
            });
        }
        let lock = self.meta.migration_lock(id).await?;
        let migrator = AdminRoles::for_project(id).migrator().clone();
        let password = SecretString::from(URL_SAFE_NO_PAD.encode(random::<24>()?));
        let verifier = scram::verifier(
            password.expose_secret(),
            &random::<16>()?,
            scram::ITERATIONS,
        );

        let mut admin = PgConnection::connect_with(&self.admin).await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            // Oturum varsayılanı: migration 4 dakikayı geçerse veya bir kilidi 30 sn beklerse PostgreSQL
            // keser. CLI çalışırken asıl sınır `migration_timeout` (kullanıcı SQL'i bunları değiştirebilir).
            // shortcut: CLI çöker ve SQL bu ayarları kaldırmışsa oturum sürebilir; VALID UNTIL açık oturumu
            // kapatmaz. Kalıcı görev kaydı (sonraki çalıştırmada temizlik) gelince kapanır.
            "ALTER ROLE {migrator} RESET ALL;
             ALTER ROLE {migrator} SET transaction_timeout = '4min';
             ALTER ROLE {migrator} SET lock_timeout = '30s';
             ALTER ROLE {migrator} LOGIN PASSWORD {};
             DO $$ BEGIN
               EXECUTE format('ALTER ROLE %I VALID UNTIL %L', '{}', now() + interval '5 minutes');
             END $$;",
            quote_literal(&verifier),
            migrator.as_str(),
        )))
        .execute(&mut admin)
        .await?;

        let result = match tokio::time::timeout(
            self.migration_timeout,
            self.apply_as_owner(id, &migrator, &password, sql),
        )
        .await
        {
            Ok(r) => r,
            // Kullanıcı SQL'i oturum sınırlarını kaldırabilir (`SET transaction_timeout = 0`); asıl
            // sınır burada. Bırakılan bağlantının sunucudaki işi yönetim bağlantısından kesilir.
            Err(_) => sqlx::query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1",
            )
            .bind(migrator.as_str())
            .execute(&mut admin)
            .await
            .map_err(TenantError::from)
            .and(Err(TenantError::MigrationTimeout)),
        };

        // Sonuç ne olursa olsun rol kapanır.
        let closed = sqlx::raw_sql(AssertSqlSafe(format!(
            "ALTER ROLE {migrator} NOLOGIN PASSWORD NULL VALID UNTIL 'infinity'"
        )))
        .execute(&mut admin)
        .await;
        admin.close().await?;
        lock.close().await?;
        closed?;
        result
    }

    async fn apply_as_owner(
        &self,
        id: ProjectId,
        migrator: &RoleName,
        password: &SecretString,
        sql: &str,
    ) -> Result<(), TenantError> {
        let opts = self
            .admin
            .clone()
            .username(migrator.as_str())
            .password(password.expose_secret())
            .database(&db_name(id));
        let mut c = PgConnection::connect_with(&opts).await?;
        let mut tx = c.begin().await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "SET LOCAL ROLE {}; SET LOCAL search_path = public;",
            AdminRoles::for_project(id).owner()
        )))
        .execute(&mut *tx)
        .await?;
        // Kullanıcı SQL'i: bu bağlantının yetkisi migrator / owner ile sınırlı.
        // shortcut: dosyadaki COMMIT / ROLLBACK dış transaction'ı bitirir, hata sonrası önceki kısım
        // kalıcı olabilir (yetki owner / migrator'ın üstüne çıkmaz); sürümlü migration'larla ayrıştırılır.
        sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
            .execute(&mut *tx)
            .await?;
        // Geçmiş aynı transaction'da: kopya (branch) şemayı buradan kurar. Kullanıcı SQL'i rolü
        // değiştirmiş olabilir; kayıt yine sahibin hakkıyla yazılır.
        sqlx::raw_sql(AssertSqlSafe(format!(
            "SET LOCAL ROLE {}",
            AdminRoles::for_project(id).owner()
        )))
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
        tx.commit().await?;
        c.close().await?;
        Ok(())
    }

    /// Son durum geçişi. Durum bu arada değiştiyse (ör. silme başladı) başarı bildirilmez.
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

    /// Önce meta'ya yazılır, sonra role verilir. Sır zaten varsa o kullanılır: eşzamanlı
    /// veya tekrarlanan çalışmalar aynı şifrede buluşur.
    async fn login_password(&self, id: ProjectId) -> Result<SecretString, TenantError> {
        let stored = self
            .meta
            .tenant_credentials(id)
            .await?
            .and_then(|c| c.secret);
        let sealed = match stored {
            Some(s) => s,
            None => {
                // ASCII (base64url): SASLprep gerekmez. 24 bayt = 192 bit.
                let candidate = SecretString::from(URL_SAFE_NO_PAD.encode(random::<24>()?));
                let sealed = envelope::seal_login_password(&self.master, id, &candidate)?;
                self.meta.insert_login_secret_if_absent(id, &sealed).await?;
                self.meta
                    .tenant_credentials(id)
                    .await?
                    .and_then(|c| c.secret)
                    .ok_or(DbError::Inconsistent("login sırrı yazıldıktan sonra yok"))?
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
            // başka bir çalışma araya girdi
            Err(e) if is_code(&e, DUPLICATE_OBJECT) || is_code(&e, UNIQUE_VIOLATION) => {}
            Err(e) => return Err(e.into()),
        }
    }

    // Yarım kalmış veya elle değiştirilmiş roller tasarımdaki özelliklere döner.
    // shortcut: login, anon / user / service'e SET hakkıyla üye; projenin kendi tetikleyici kodu istek
    // sırasında service'e (BYPASSRLS) geçebilir veya claim'i değiştirebilir. Etki aynı projeyle sınırlı
    // (kodu yazan geliştirici zaten ön yüzü yönetir); sk_ anahtarları gelince ayrı login rolleri.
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
        // transaction bloğunda çalışmaz: tek başına gönderilir. İzinler ayarlanana kadar
        // kimse bağlanamaz (PUBLIC'in varsayılan CONNECT hakkı oluşturma anında geçerlidir).
        // Dil ayarı kümeden bağımsız: `lower()` Unicode tam eşlemesiyle Rust'ın `to_lowercase`'iyle
        // aynı (e-posta benzersizliği ile giriş sayacı aynı anahtarı görür; tr / az kümede de).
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
    // shortcut: aynı adlı eski veritabanı (ör. meta yeniden kurulduysa) bu projeye ait mi
    // denetlenmez, yeniden kullanılır; kalıcı kurulum kimliği gelince adlar ona bağlanır.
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

/// `p_<id>` içinde, tek transaction.
/// Kilit beklerken `lock_timeout` doldu.
const LOCK_NOT_AVAILABLE: &str = "55P03";
/// Kilit zaman aşımında bir sürümün en çok deneme sayısı.
const LOCK_RETRIES: u32 = 3;

/// `qala.schema_migrations`'ta olmayan sürümleri sırayla uygular; uygulanan sayıyı döner.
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
                        "tenant migration kilit bekledi, yeniden"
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
    // Uzun kilit beklemesi tablodaki tüm istekleri arkasında bekletir: kısa bekle, sonra yeniden dene.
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
         -- IN SCHEMA eklenmez: şema bazlı REVOKE, küresel PUBLIC EXECUTE varsayılanını kaldırmaz
         ALTER DEFAULT PRIVILEGES FOR ROLE {owner} REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ALTER DEFAULT PRIVILEGES FOR ROLE {system} REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         CREATE SCHEMA IF NOT EXISTS auth AUTHORIZATION {system};
         CREATE SCHEMA IF NOT EXISTS storage AUTHORIZATION {system};
         CREATE SCHEMA IF NOT EXISTS qala AUTHORIZATION {system};
         GRANT USAGE ON SCHEMA auth TO {readers};
         SET LOCAL ROLE {system};
         -- Uygulanmış tenant migration sürümleri (crates/qala-tenant/src/migrations.rs).
         CREATE TABLE IF NOT EXISTS qala.schema_migrations (
             version    integer PRIMARY KEY CHECK (version > 0),
             name       text NOT NULL,
             applied_at timestamptz NOT NULL DEFAULT now()
         );
         -- fail-closed: claim yoksa NULL, politika reddeder.
         -- anon/service claim'i '' yazılır: nullif cast'ten önce olmalı, ''::jsonb hata verir.
         CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid
         LANGUAGE sql STABLE PARALLEL SAFE
         SET search_path = pg_catalog, pg_temp AS $$
           SELECT (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid
         $$;
         GRANT EXECUTE ON FUNCTION auth.uid() TO {readers};

         -- Kullanıcılar. FORCE yok: sahibi system, aşağıdaki SECURITY DEFINER fonksiyonları
         -- tüm satırları görmeli. Diğer rollerin tabloya tek yolu: kendi satırı, parola özeti hariç.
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

         -- Kayıt ve giriş anonim isteklerdir; anon tabloya değil yalnızca bu iki fonksiyona erişir.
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
         -- Parola değişimi: eski özet hâlâ aynıysa yenisi yazılır ve sürüm artar (tek adım).
         CREATE OR REPLACE FUNCTION auth.change_password(p_id uuid, p_old_hash text, p_new_hash text)
         RETURNS integer LANGUAGE sql VOLATILE SECURITY DEFINER
         SET search_path = pg_catalog, pg_temp AS $$
           UPDATE auth.users SET password_hash = p_new_hash, token_version = token_version + 1
           WHERE id = p_id AND password_hash = p_old_hash
           RETURNING token_version
         $$;
         -- Çıkışta sürüm artar; access token'daki `tv` güncel sürümle eşleşmezse reddedilir.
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
