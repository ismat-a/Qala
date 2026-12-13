//! Meta veritabanı (`qala_meta`): projelerin durumu ve şifreli bağlantı sırları.
//!
//! Bağlantı Qala'nın yönetim rolüyle açılır; proje rolleri bu veritabanına bağlanamaz
//! (migration `PUBLIC CONNECT`'i kapatır).

use std::fmt;
use std::time::Duration;

use qala_types::secret::TokenHash;
use qala_types::{ApiKeyId, ProjectId};
use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::envelope::{MasterKeys, SealedSecret};
use crate::error::DbError;

/// `migrations/meta` derlemeye gömülüdür: tek binary, çalışma anında dosya gerekmez.
pub static MIGRATOR: Migrator = sqlx::migrate!("../../migrations/meta");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectStatus {
    Provisioning,
    Warming,
    Active,
    /// Geri dönüşüm kutusunda: API 410 döner, `restore` ile geri alınır; süresi dolunca
    /// uzlaştırıcı silme akışına devreder.
    SoftDeleted,
    Deleting,
    Deleted,
}

impl ProjectStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Provisioning => "provisioning",
            Self::Warming => "warming",
            Self::Active => "active",
            Self::SoftDeleted => "soft_deleted",
            Self::Deleting => "deleting",
            Self::Deleted => "deleted",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "provisioning" => Self::Provisioning,
            "warming" => Self::Warming,
            "active" => Self::Active,
            "soft_deleted" => Self::SoftDeleted,
            "deleting" => Self::Deleting,
            "deleted" => Self::Deleted,
            _ => return None,
        })
    }
}

impl fmt::Display for ProjectStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Havuz açmak için gereken her şey, tek sorguda.
#[derive(Debug)]
pub struct TenantCredentials {
    pub status: ProjectStatus,
    /// Proje `provisioning` iken henüz olmayabilir.
    pub secret: Option<SealedSecret>,
}

#[derive(Debug, Clone)]
pub struct MetaDb {
    pool: PgPool,
}

impl MetaDb {
    pub fn connect_lazy(opts: PgConnectOptions, max_connections: u32) -> Self {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .min_connections(0)
            .acquire_timeout(Duration::from_secs(2))
            .idle_timeout(Some(Duration::from_secs(300)))
            .connect_lazy_with(opts.application_name("qala-meta"));
        Self { pool }
    }

    /// Bekleyen meta migration'larını uygular; uygulanmış olanları atlar.
    pub async fn migrate(&self) -> Result<(), DbError> {
        MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    /// Yeni proje kaydı (`provisioning`) ve kurulum işi, tek transaction'da (outbox): kayıt
    /// varsa iş de vardır. Kimlik meta'dan gelir.
    pub async fn create_project(&self, slug: &str) -> Result<ProjectId, DbError> {
        let mut tx = self.pool.begin().await?;
        let id: i64 = sqlx::query_scalar("INSERT INTO projects (slug) VALUES ($1) RETURNING id")
            .bind(slug)
            .fetch_one(&mut *tx)
            .await?;
        let id = ProjectId::new(id).ok_or(DbError::Inconsistent("projects.id pozitif değil"))?;
        crate::ops::enqueue_in(&mut tx, crate::ops::OpKind::Provision, id).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn project_status(&self, id: ProjectId) -> Result<Option<ProjectStatus>, DbError> {
        let row: Option<String> = sqlx::query_scalar("SELECT status FROM projects WHERE id = $1")
            .bind(id.get())
            .fetch_optional(&self.pool)
            .await?;
        row.map(|s| parse_status(&s)).transpose()
    }

    /// Projenin tenant şema sürümü (meta'daki kayıt).
    pub async fn schema_version(&self, id: ProjectId) -> Result<Option<i32>, DbError> {
        Ok(
            sqlx::query_scalar("SELECT schema_version FROM projects WHERE id = $1")
                .bind(id.get())
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn set_schema_version(&self, id: ProjectId, version: i32) -> Result<(), DbError> {
        sqlx::query("UPDATE projects SET schema_version = $2, updated_at = now() WHERE id = $1")
            .bind(id.get())
            .bind(version)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Durum yalnızca `from` içindeyse `to` olur. Değiştiyse `true`.
    pub async fn transition_status(
        &self,
        id: ProjectId,
        from: &[ProjectStatus],
        to: ProjectStatus,
    ) -> Result<bool, DbError> {
        let from: Vec<&str> = from.iter().map(|s| s.as_str()).collect();
        let done = sqlx::query(
            "UPDATE projects SET status = $3, updated_at = now() WHERE id = $1 AND status = ANY($2)",
        )
        .bind(id.get())
        .bind(&from)
        .bind(to.as_str())
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// MCP yazma araçları açık mı (varsayılan kapalı). Proje yoksa `false`.
    pub async fn project_mcp_writes(&self, id: ProjectId) -> Result<bool, DbError> {
        let row: Option<bool> = sqlx::query_scalar("SELECT mcp_writes FROM projects WHERE id = $1")
            .bind(id.get())
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.unwrap_or(false))
    }

    /// MCP yazma araçlarını açar / kapatır. Proje yoksa `false`.
    pub async fn set_project_mcp_writes(&self, id: ProjectId, on: bool) -> Result<bool, DbError> {
        let r =
            sqlx::query("UPDATE projects SET mcp_writes = $2, updated_at = now() WHERE id = $1")
                .bind(id.get())
                .bind(on)
                .execute(&self.pool)
                .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Projeye özel CORS listesi; liste atanmamışsa veya proje yoksa `None`.
    pub async fn project_cors_origins(
        &self,
        id: ProjectId,
    ) -> Result<Option<Vec<String>>, DbError> {
        let row: Option<Option<Vec<String>>> =
            sqlx::query_scalar("SELECT cors_origins FROM projects WHERE id = $1")
                .bind(id.get())
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.flatten())
    }

    /// Listeyi yazar (`None`: genel ayara döner). Proje yoksa `false`.
    pub async fn set_project_cors_origins(
        &self,
        id: ProjectId,
        origins: Option<&[String]>,
    ) -> Result<bool, DbError> {
        let r =
            sqlx::query("UPDATE projects SET cors_origins = $2, updated_at = now() WHERE id = $1")
                .bind(id.get())
                .bind(origins)
                .execute(&self.pool)
                .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Sır yoksa yazar, varsa dokunmaz. Eşzamanlı provisioning çalışmaları böylece tek
    /// şifrede buluşur. Yazdıysa `true`.
    pub async fn insert_login_secret_if_absent(
        &self,
        id: ProjectId,
        s: &SealedSecret,
    ) -> Result<bool, DbError> {
        let done = sqlx::query(
            "INSERT INTO project_secrets (project_id, master_key_id, wrapped_dek, login_password)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (project_id) DO NOTHING",
        )
        .bind(id.get())
        .bind(s.master_key_id)
        .bind(&s.wrapped_dek)
        .bind(&s.ciphertext)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    pub async fn delete_login_secret(&self, id: ProjectId) -> Result<(), DbError> {
        sqlx::query("DELETE FROM project_secrets WHERE project_id = $1")
            .bind(id.get())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Proje yoksa `None`.
    pub async fn tenant_credentials(
        &self,
        id: ProjectId,
    ) -> Result<Option<TenantCredentials>, DbError> {
        type Row = (String, Option<i16>, Option<Vec<u8>>, Option<Vec<u8>>);
        let row: Option<Row> = sqlx::query_as(
            "SELECT p.status, s.master_key_id, s.wrapped_dek, s.login_password
             FROM projects p LEFT JOIN project_secrets s ON s.project_id = p.id
             WHERE p.id = $1",
        )
        .bind(id.get())
        .fetch_optional(&self.pool)
        .await?;
        let Some((status, key_id, dek, password)) = row else {
            return Ok(None);
        };
        let secret = match (key_id, dek, password) {
            (Some(master_key_id), Some(wrapped_dek), Some(ciphertext)) => Some(SealedSecret {
                master_key_id,
                wrapped_dek,
                ciphertext,
            }),
            _ => None,
        };
        Ok(Some(TenantCredentials {
            status: parse_status(&status)?,
            secret,
        }))
    }

    /// Yeni anahtarın özetini kaydeder. `kind`: `pk` veya `sk`; `ttl` verilirse süreli.
    pub async fn insert_api_key(
        &self,
        id: ProjectId,
        kind: &str,
        hash: &TokenHash,
        ttl: Option<Duration>,
    ) -> Result<ApiKeyId, DbError> {
        let key: Uuid = sqlx::query_scalar(
            "INSERT INTO api_keys (project_id, kind, key_hash, expires_at)
             VALUES ($1, $2, $3, now() + make_interval(secs => $4)) RETURNING id",
        )
        .bind(id.get())
        .bind(kind)
        .bind(hash.as_bytes().as_slice())
        .bind(ttl.map(|d| d.as_secs_f64()))
        .fetch_one(&self.pool)
        .await?;
        Ok(ApiKeyId::from_uuid(key))
    }

    /// Anahtarı iptal eder; anahtar yok veya zaten iptal edilmişse `false`.
    pub async fn revoke_api_key(&self, hash: &TokenHash) -> Result<bool, DbError> {
        let r = sqlx::query(
            "UPDATE api_keys SET revoked_at = now() WHERE key_hash = $1 AND revoked_at IS NULL",
        )
        .bind(hash.as_bytes().as_slice())
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Anahtarı kimliğiyle iptal eder (anahtarın kendisi kaybolmuşsa).
    pub async fn revoke_api_key_id(&self, id: ApiKeyId) -> Result<bool, DbError> {
        let r = sqlx::query(
            "UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Geçerli (iptal edilmemiş, süresi dolmamış) anahtar; yoksa `None`.
    pub async fn api_key(&self, hash: &TokenHash) -> Result<Option<ApiKeyRecord>, DbError> {
        let row: Option<(Uuid, i64, String, Option<f64>)> = sqlx::query_as(
            "SELECT id, project_id, kind, EXTRACT(EPOCH FROM expires_at - now())::float8
             FROM api_keys
             WHERE key_hash = $1 AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > now())",
        )
        .bind(hash.as_bytes().as_slice())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(id, project, kind, expires_in)| {
            Ok(ApiKeyRecord {
                id: ApiKeyId::from_uuid(id),
                project: ProjectId::new(project)
                    .ok_or(DbError::Inconsistent("api_keys.project_id"))?,
                kind,
                expires_in: expires_in.map(|s| Duration::from_secs_f64(s.max(0.0))),
            })
        })
        .transpose()
    }

    /// İptal edilmemiş anahtarın projesi; yoksa `None`.
    /// Eski anahtarın yerine yenisini yazar; eski anahtar `overlap` sonra düşer (daha önce
    /// düşecekse o an kalır). Eski anahtar geçerli değilse `None`.
    pub async fn rotate_api_key(
        &self,
        old: &TokenHash,
        new: &TokenHash,
        overlap: Duration,
    ) -> Result<Option<ApiKeyId>, DbError> {
        let mut tx = self.pool.begin().await?;
        let row: Option<(i64, String)> = sqlx::query_as(
            "UPDATE api_keys
             SET expires_at = LEAST(coalesce(expires_at, 'infinity'),
                                    now() + make_interval(secs => $2))
             WHERE key_hash = $1 AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > now())
             RETURNING project_id, kind",
        )
        .bind(old.as_bytes().as_slice())
        .bind(overlap.as_secs_f64())
        .fetch_optional(&mut *tx)
        .await?;
        let Some((project, kind)) = row else {
            return Ok(None);
        };
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO api_keys (project_id, kind, key_hash) VALUES ($1, $2, $3) RETURNING id",
        )
        .bind(project)
        .bind(kind)
        .bind(new.as_bytes().as_slice())
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(ApiKeyId::from_uuid(id)))
    }

    /// Projenin anahtarları, en yeni önce (iptal edilenler dahil).
    pub async fn list_api_keys(&self, project: ProjectId) -> Result<Vec<ApiKeyInfo>, DbError> {
        let rows: Vec<ApiKeyRow> = sqlx::query_as(
            "SELECT id, kind, EXTRACT(EPOCH FROM created_at)::int8,
                    EXTRACT(EPOCH FROM expires_at)::int8, EXTRACT(EPOCH FROM last_used_at)::int8,
                    EXTRACT(EPOCH FROM revoked_at)::int8
             FROM api_keys WHERE project_id = $1 ORDER BY created_at DESC",
        )
        .bind(project.get())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, kind, created_at, expires_at, last_used_at, revoked_at)| ApiKeyInfo {
                    id: ApiKeyId::from_uuid(id),
                    kind,
                    created_at,
                    expires_at,
                    last_used_at,
                    revoked_at,
                },
            )
            .collect())
    }

    /// Kullanılan anahtarların `last_used_at`'ını topluca yazar (istek başına yazma yok).
    pub async fn touch_api_keys(&self, ids: &[ApiKeyId]) -> Result<(), DbError> {
        if ids.is_empty() {
            return Ok(());
        }
        let ids: Vec<Uuid> = ids.iter().map(|i| *i.as_uuid()).collect();
        sqlx::query("UPDATE api_keys SET last_used_at = now() WHERE id = ANY($1)")
            .bind(ids)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Kullanım sayaçlarını bugünün (UTC) satırlarına ekler.
    pub async fn add_usage(&self, rows: &[(ProjectId, &'static str, i64)]) -> Result<(), DbError> {
        if rows.is_empty() {
            return Ok(());
        }
        let projects: Vec<i64> = rows.iter().map(|r| r.0.get()).collect();
        let metrics: Vec<&str> = rows.iter().map(|r| r.1).collect();
        let counts: Vec<i64> = rows.iter().map(|r| r.2).collect();
        // Silinmiş projenin sayacı sessizce düşer (JOIN), FK hatası tüm partiyi kaybettirmez.
        sqlx::query(
            "INSERT INTO usage_daily (project_id, day, metric, count)
             SELECT u.p, (now() AT TIME ZONE 'UTC')::date, u.m, u.c
             FROM unnest($1::int8[], $2::text[], $3::int8[]) AS u(p, m, c)
             JOIN projects ON projects.id = u.p
             ON CONFLICT (project_id, day, metric)
             DO UPDATE SET count = usage_daily.count + EXCLUDED.count",
        )
        .bind(projects)
        .bind(metrics)
        .bind(counts)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Son `days` günün sayaçları, yeniden eskiye: (gün `YYYY-MM-DD`, metrik, sayı).
    pub async fn usage(
        &self,
        project: ProjectId,
        days: i32,
    ) -> Result<Vec<(String, String, i64)>, DbError> {
        Ok(sqlx::query_as(
            "SELECT to_char(day, 'YYYY-MM-DD'), metric, count FROM usage_daily
             WHERE project_id = $1 AND day > (now() AT TIME ZONE 'UTC')::date - $2
             ORDER BY day DESC, metric",
        )
        .bind(project.get())
        .bind(days)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Idempotency kaydını alır. Yeni kayıt (veya 24 saati geçmiş ya da kirası 60 sn önce
    /// dolmuş eski kayıt) yazıldıysa `Begun`; yoksa mevcut kaydın durumu.
    pub async fn idempotency_begin(
        &self,
        project: ProjectId,
        principal: &str,
        key: &str,
        fingerprint: &[u8],
    ) -> Result<Idempotency, DbError> {
        let took: Option<bool> = sqlx::query_scalar(
            "INSERT INTO idempotency_keys (project_id, principal, key, fingerprint)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (project_id, principal, key) DO UPDATE
               SET fingerprint = EXCLUDED.fingerprint, status = NULL, response = NULL,
                   started_at = now()
               WHERE idempotency_keys.started_at < now() - interval '24 hours'
                  OR (idempotency_keys.status IS NULL
                      AND idempotency_keys.started_at < now() - interval '60 seconds'
                      AND idempotency_keys.fingerprint = EXCLUDED.fingerprint)
             RETURNING true",
        )
        .bind(project.get())
        .bind(principal)
        .bind(key)
        .bind(fingerprint)
        .fetch_optional(&self.pool)
        .await?;
        if took.is_some() {
            return Ok(Idempotency::Begun);
        }
        let row: Option<(Vec<u8>, Option<i16>, Option<String>)> = sqlx::query_as(
            "SELECT fingerprint, status, response FROM idempotency_keys
             WHERE project_id = $1 AND principal = $2 AND key = $3",
        )
        .bind(project.get())
        .bind(principal)
        .bind(key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(match row {
            // arada süpürüldü: bir sonraki deneme yeniden yazar
            None => Idempotency::InFlight,
            Some((f, _, _)) if f != fingerprint => Idempotency::Mismatch,
            Some((_, Some(status), Some(body))) => Idempotency::Done { status, body },
            Some(_) => Idempotency::InFlight,
        })
    }

    /// Başarılı isteğin yanıtını yazar.
    pub async fn idempotency_finish(
        &self,
        project: ProjectId,
        principal: &str,
        key: &str,
        status: i16,
        body: &str,
    ) -> Result<(), DbError> {
        sqlx::query(
            "UPDATE idempotency_keys SET status = $4, response = $5
             WHERE project_id = $1 AND principal = $2 AND key = $3 AND status IS NULL",
        )
        .bind(project.get())
        .bind(principal)
        .bind(key)
        .bind(status)
        .bind(body)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// İstek hatayla bittiyse kaydı siler: istemci aynı anahtarla yeniden deneyebilir.
    pub async fn idempotency_abort(
        &self,
        project: ProjectId,
        principal: &str,
        key: &str,
    ) -> Result<(), DbError> {
        sqlx::query(
            "DELETE FROM idempotency_keys
             WHERE project_id = $1 AND principal = $2 AND key = $3 AND status IS NULL",
        )
        .bind(project.get())
        .bind(principal)
        .bind(key)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 24 saati geçen kayıtları siler (en çok `limit`). Silinen sayısı.
    pub async fn delete_expired_idempotency(&self, limit: i64) -> Result<u64, DbError> {
        let r = sqlx::query(
            "DELETE FROM idempotency_keys WHERE ctid = ANY (ARRAY(
                 SELECT ctid FROM idempotency_keys
                 WHERE started_at < now() - interval '24 hours' LIMIT $1))",
        )
        .bind(limit)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected())
    }

    /// Yeni refresh token'ın özetini kaydeder (süresi dolanları periyodik bakım siler). `family`:
    /// oturum kimliği; döndürmede eski token'ınki, yeni girişte yeni bir kimlik. `started_at`:
    /// oturumun başladığı an (unix sn), yeni oturumda `None`.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_refresh_token(
        &self,
        project: ProjectId,
        user: Uuid,
        token_version: i32,
        hash: &TokenHash,
        ttl_secs: i64,
        family: Uuid,
        started_at: Option<i64>,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO refresh_tokens
                 (token_hash, project_id, user_id, token_version, expires_at, family_id, started_at)
             VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5), $6,
                     COALESCE(to_timestamp($7), now()))",
        )
        .bind(hash.as_bytes().as_slice())
        .bind(project.get())
        .bind(user)
        .bind(token_version)
        .bind(ttl_secs as f64)
        .bind(family)
        .bind(started_at.map(|s| s as f64))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Token'ı tek seferlik kullanır. Yok, süresi dolmuş veya daha önce kullanılmışsa `None`.
    pub async fn consume_refresh_token(
        &self,
        project: ProjectId,
        hash: &TokenHash,
    ) -> Result<Option<RefreshToken>, DbError> {
        let row: Option<RefreshRow> = sqlx::query_as(
            "UPDATE refresh_tokens SET used_at = now()
             WHERE token_hash = $1 AND project_id = $2 AND used_at IS NULL AND expires_at > now()
             RETURNING user_id, token_version, family_id,
                       EXTRACT(EPOCH FROM started_at)::int8, NULL::float8",
        )
        .bind(hash.as_bytes().as_slice())
        .bind(project.get())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(RefreshToken::from))
    }

    /// Süresi dolmamış token (kullanılmış olsa da). Süresi dolmuş token kimsenin oturumunu kapatamaz.
    pub async fn refresh_token(
        &self,
        project: ProjectId,
        hash: &TokenHash,
    ) -> Result<Option<RefreshToken>, DbError> {
        let row: Option<RefreshRow> = sqlx::query_as(
            "SELECT user_id, token_version, family_id, EXTRACT(EPOCH FROM started_at)::int8,
                    EXTRACT(EPOCH FROM now() - used_at)::float8
             FROM refresh_tokens
             WHERE token_hash = $1 AND project_id = $2 AND expires_at > now()",
        )
        .bind(hash.as_bytes().as_slice())
        .bind(project.get())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(RefreshToken::from))
    }

    /// Ailenin henüz kullanılmamış token'larını siler (tolerans penceresinde yeniden deneme: önceki
    /// yanıtın taşıdığı halef geçersizleşir, ailede tek canlı token kalır). Silinen sayısı.
    pub async fn drop_unused_in_family(
        &self,
        project: ProjectId,
        family: Uuid,
    ) -> Result<u64, DbError> {
        Ok(sqlx::query(
            "DELETE FROM refresh_tokens
             WHERE project_id = $1 AND family_id = $2 AND used_at IS NULL",
        )
        .bind(project.get())
        .bind(family)
        .execute(&self.pool)
        .await?
        .rows_affected())
    }

    /// Kullanıcının bir oturumunu (ailenin tüm token'larını) siler; oturum yoksa `false`.
    pub async fn revoke_session(
        &self,
        project: ProjectId,
        user: Uuid,
        family: Uuid,
    ) -> Result<bool, DbError> {
        let n = sqlx::query(
            "DELETE FROM refresh_tokens
             WHERE project_id = $1 AND user_id = $2 AND family_id = $3",
        )
        .bind(project.get())
        .bind(user)
        .bind(family)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    /// Kullanıcının açık oturumları (verilen nesilde, en yeni önce).
    pub async fn list_sessions(
        &self,
        project: ProjectId,
        user: Uuid,
        token_version: i32,
    ) -> Result<Vec<SessionInfo>, DbError> {
        let rows: Vec<(Uuid, i64, i64, i64)> = sqlx::query_as(
            "SELECT family_id, EXTRACT(EPOCH FROM started_at)::int8,
                    EXTRACT(EPOCH FROM created_at)::int8, EXTRACT(EPOCH FROM expires_at)::int8
             FROM refresh_tokens
             WHERE project_id = $1 AND user_id = $2 AND token_version = $3
               AND used_at IS NULL AND expires_at > now()
             ORDER BY created_at DESC",
        )
        .bind(project.get())
        .bind(user)
        .bind(token_version)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, started_at, last_refreshed_at, expires_at)| SessionInfo {
                    id,
                    started_at,
                    last_refreshed_at,
                    expires_at,
                },
            )
            .collect())
    }

    /// Kullanıcının `below_version`'dan eski nesildeki refresh token'larını siler; arada açılmış
    /// güncel oturumlar kalır.
    pub async fn revoke_refresh_tokens(
        &self,
        project: ProjectId,
        user: Uuid,
        below_version: i32,
    ) -> Result<(), DbError> {
        sqlx::query(
            "DELETE FROM refresh_tokens
             WHERE project_id = $1 AND user_id = $2 AND token_version < $3",
        )
        .bind(project.get())
        .bind(user)
        .bind(below_version)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Süresi dolmuş refresh token'lardan en çok `limit` tanesini siler; silinen sayı.
    pub async fn delete_expired_refresh_tokens(&self, limit: i64) -> Result<u64, DbError> {
        let r = sqlx::query(
            "DELETE FROM refresh_tokens WHERE token_hash IN
               (SELECT token_hash FROM refresh_tokens WHERE expires_at < now() LIMIT $1)",
        )
        .bind(limit)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected())
    }

    /// Projenin etkin imza anahtarı `(kid, şifreli özel anahtar)`.
    pub async fn signing_key(
        &self,
        id: ProjectId,
    ) -> Result<Option<(String, SealedSecret)>, DbError> {
        let row: Option<(String, i16, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT kid, master_key_id, wrapped_dek, private_key FROM signing_keys
             WHERE project_id = $1 AND retired_at IS NULL",
        )
        .bind(id.get())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(kid, master_key_id, wrapped_dek, ciphertext)| {
            (
                kid,
                SealedSecret {
                    master_key_id,
                    wrapped_dek,
                    ciphertext,
                },
            )
        }))
    }

    /// Etkin anahtar yoksa yazar; eşzamanlı ilk istekler `signing_key` ile aynı anahtarda buluşur.
    pub async fn insert_signing_key_if_absent(
        &self,
        id: ProjectId,
        kid: &str,
        s: &SealedSecret,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO signing_keys (project_id, kid, master_key_id, wrapped_dek, private_key)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT DO NOTHING",
        )
        .bind(id.get())
        .bind(kid)
        .bind(s.master_key_id)
        .bind(&s.wrapped_dek)
        .bind(&s.ciphertext)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Ana anahtar sürümü başına şifreli sır sayısı (`project_secrets` + `signing_keys`,
    /// emekli imza anahtarları dahil, + `webhooks`, `mfa_totp`, `oauth_providers`), artan sürüm sırasıyla.
    pub async fn master_key_usage(&self) -> Result<Vec<(i16, i64)>, DbError> {
        Ok(sqlx::query_as(
            "SELECT master_key_id, count(*) FROM (
                 SELECT master_key_id FROM project_secrets
                 UNION ALL
                 SELECT master_key_id FROM signing_keys
                 UNION ALL
                 SELECT master_key_id FROM webhooks
                 UNION ALL
                 SELECT master_key_id FROM mfa_totp
                 UNION ALL
                 SELECT master_key_id FROM oauth_providers
             ) s
             GROUP BY master_key_id ORDER BY master_key_id",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Halkadaki eski sürümlerle sarılı tüm DEK'leri etkin anahtarla yeniden sarar; yeniden
    /// sarılan satır sayısını döner. Şifreli sırlar değişmez.
    ///
    /// Her parti (en çok `batch` satır) kendi transaction'ında kilitlenir ve yazılır: yarıda
    /// kesilirse her satır ya eski ya yeni anahtarla tutarlıdır, komut tekrar çalıştırılabilir.
    /// Halkada olmayan sürümle sarılı satırlara dokunulmaz ([`Self::master_key_usage`] gösterir).
    /// Bir satır çözülemezse (halkadaki eski anahtar yanlış, veri bozuk) iş o partide durur;
    /// o partinin yazdıkları geri alınır, önceki partiler kalır.
    pub async fn rewrap_master_keys(&self, keys: &MasterKeys, batch: i64) -> Result<u64, DbError> {
        let mut total = 0;
        for table in [
            &PROJECT_SECRETS,
            &SIGNING_KEYS,
            &WEBHOOK_SECRETS,
            &TOTP_SECRETS,
            &OAUTH_SECRETS,
        ] {
            loop {
                let n = self.rewrap_batch(keys, batch, table).await?;
                total += n;
                if n == 0 {
                    break;
                }
            }
        }
        Ok(total)
    }

    async fn rewrap_batch(
        &self,
        keys: &MasterKeys,
        batch: i64,
        table: &SealedTable,
    ) -> Result<u64, DbError> {
        let old: Vec<i16> = keys.ids().filter(|&id| id != keys.active().id()).collect();
        if old.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        let rows: Vec<SealedRow> = sqlx::query_as(table.select)
            .bind(&old)
            .bind(batch.max(1))
            .fetch_all(&mut *tx)
            .await?;
        for (ctid, project, master_key_id, wrapped_dek, ciphertext) in &rows {
            let project = ProjectId::new(*project)
                .ok_or(DbError::Inconsistent("proje kimliği pozitif değil"))?;
            let sealed = SealedSecret {
                master_key_id: *master_key_id,
                wrapped_dek: wrapped_dek.clone(),
                ciphertext: ciphertext.clone(),
            };
            let rewrapped = keys
                .rewrap(project, &sealed)
                .inspect_err(|e| {
                    tracing::error!(%project, table = table.name, error = %e, "DEK yeniden sarılamadı");
                })?
                .ok_or(DbError::Inconsistent("etkin anahtardaki satır seçildi"))?;
            sqlx::query(table.update)
                .bind(ctid)
                .bind(rewrapped.master_key_id)
                .bind(&rewrapped.wrapped_dek)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(rows.len() as u64)
    }

    /// Projenin migration kilidi (oturum düzeyinde advisory lock, `qala_meta`'da). Bağlantı
    /// havuzdan koparılır: kilit, dönen bağlantı kapanınca (drop dahil) kendiliğinden bırakılır.
    pub async fn migration_lock(&self, id: ProjectId) -> Result<PgConnection, DbError> {
        let mut conn = self.pool.acquire().await?.detach();
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(id.get())
            .execute(&mut conn)
            .await?;
        Ok(conn)
    }

    pub(crate) fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }
}

/// Zarf şifreli sır tutan tablo; rotasyon yalnızca `master_key_id` ve `wrapped_dek`'i yazar.
/// Satır, kilitli olduğu transaction içinde `ctid` ile bulunur (kilitliyken değişmez).
struct SealedTable {
    name: &'static str,
    /// `$1`: eski sürümler, `$2`: parti boyu. Kolonlar: ctid, proje, sürüm, sarılı DEK, şifreli metin.
    select: &'static str,
    /// `$1`: ctid, `$2`: yeni sürüm, `$3`: yeni sarılı DEK.
    update: &'static str,
}

/// ctid, proje, ana anahtar sürümü, sarılı DEK, şifreli metin.
type SealedRow = (String, i64, i16, Vec<u8>, Vec<u8>);

const PROJECT_SECRETS: SealedTable = SealedTable {
    name: "project_secrets",
    select: "SELECT ctid::text, project_id, master_key_id, wrapped_dek, login_password
             FROM project_secrets WHERE master_key_id = ANY($1)
             LIMIT $2 FOR UPDATE",
    update: "UPDATE project_secrets SET master_key_id = $2, wrapped_dek = $3, updated_at = now()
             WHERE ctid = $1::tid",
};

const SIGNING_KEYS: SealedTable = SealedTable {
    name: "signing_keys",
    select: "SELECT ctid::text, project_id, master_key_id, wrapped_dek, private_key
             FROM signing_keys WHERE master_key_id = ANY($1)
             LIMIT $2 FOR UPDATE",
    update: "UPDATE signing_keys SET master_key_id = $2, wrapped_dek = $3 WHERE ctid = $1::tid",
};

const WEBHOOK_SECRETS: SealedTable = SealedTable {
    name: "webhooks",
    select: "SELECT ctid::text, project_id, master_key_id, wrapped_dek, secret
             FROM webhooks WHERE master_key_id = ANY($1)
             LIMIT $2 FOR UPDATE",
    update: "UPDATE webhooks SET master_key_id = $2, wrapped_dek = $3 WHERE ctid = $1::tid",
};

const TOTP_SECRETS: SealedTable = SealedTable {
    name: "mfa_totp",
    select: "SELECT ctid::text, project_id, master_key_id, wrapped_dek, secret
             FROM mfa_totp WHERE master_key_id = ANY($1)
             LIMIT $2 FOR UPDATE",
    update: "UPDATE mfa_totp SET master_key_id = $2, wrapped_dek = $3 WHERE ctid = $1::tid",
};

const OAUTH_SECRETS: SealedTable = SealedTable {
    name: "oauth_providers",
    select: "SELECT ctid::text, project_id, master_key_id, wrapped_dek, secret
             FROM oauth_providers WHERE master_key_id = ANY($1)
             LIMIT $2 FOR UPDATE",
    update: "UPDATE oauth_providers SET master_key_id = $2, wrapped_dek = $3, updated_at = now()
             WHERE ctid = $1::tid",
};

pub(crate) fn parse_status(s: &str) -> Result<ProjectStatus, DbError> {
    ProjectStatus::parse(s).ok_or(DbError::Inconsistent("projects.status bilinmeyen değer"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_roundtrip() {
        for s in [
            ProjectStatus::Provisioning,
            ProjectStatus::Warming,
            ProjectStatus::Active,
            ProjectStatus::SoftDeleted,
            ProjectStatus::Deleting,
            ProjectStatus::Deleted,
        ] {
            assert_eq!(ProjectStatus::parse(s.as_str()), Some(s));
        }
        assert_eq!(ProjectStatus::parse("Active"), None);
    }
}

type RefreshRow = (Uuid, i32, Uuid, i64, Option<f64>);

/// Refresh token satırı.
#[derive(Debug, Clone, PartialEq)]
pub struct RefreshToken {
    pub user: Uuid,
    pub token_version: i32,
    /// Oturum kimliği.
    pub family: Uuid,
    /// Oturumun başladığı an (unix sn).
    pub started_at: i64,
    /// Kullanıldıysa kaç saniye önce.
    pub used_secs_ago: Option<f64>,
}

impl From<RefreshRow> for RefreshToken {
    fn from((user, token_version, family, started_at, used_secs_ago): RefreshRow) -> Self {
        Self {
            user,
            token_version,
            family,
            started_at,
            used_secs_ago,
        }
    }
}

/// Açık oturum (zamanlar unix sn).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: Uuid,
    pub started_at: i64,
    pub last_refreshed_at: i64,
    pub expires_at: i64,
}

type ApiKeyRow = (Uuid, String, i64, Option<i64>, Option<i64>, Option<i64>);

/// Geçerli API anahtarı.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyRecord {
    pub id: ApiKeyId,
    pub project: ProjectId,
    /// `pk` veya `sk`.
    pub kind: String,
    /// Süreliyse kalan süre.
    pub expires_in: Option<Duration>,
}

/// `idempotency_begin` sonucu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Idempotency {
    /// Kayıt bu isteğe ait; işlenip `finish` veya `abort` çağrılmalı.
    Begun,
    /// Aynı anahtar başka bir istekle (farklı gövde / yol) kullanılmış.
    Mismatch,
    /// Aynı istek hâlâ işleniyor.
    InFlight,
    /// Önceki yanıt.
    Done { status: i16, body: String },
}

/// Anahtar listesi satırı (zamanlar unix sn).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyInfo {
    pub id: ApiKeyId,
    pub kind: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
}
