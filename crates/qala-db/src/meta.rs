//! Meta database (`qala_meta`): project state and encrypted connection secrets.
//!
//! The connection is opened with Qala's admin role; project roles cannot connect to this
//! database (a migration revokes `PUBLIC CONNECT`).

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

/// `migrations/meta` is embedded at build time: one binary, no files needed at runtime.
pub static MIGRATOR: Migrator = sqlx::migrate!("../../migrations/meta");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectStatus {
    Provisioning,
    Warming,
    Active,
    /// In the recycle bin: the API returns 410, `restore` brings it back; when the time runs out
    /// the reconciler hands it to the delete flow.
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

/// Everything needed to open a pool, in one query.
#[derive(Debug)]
pub struct TenantCredentials {
    pub status: ProjectStatus,
    /// May not exist yet while the project is `provisioning`.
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

    /// Applies pending meta migrations; skips those already applied.
    pub async fn migrate(&self) -> Result<(), DbError> {
        MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    /// A new project record (`provisioning`) and its provision job, in one transaction (outbox):
    /// if the record exists, so does the job. The id comes from meta.
    pub async fn create_project(&self, slug: &str) -> Result<ProjectId, DbError> {
        let mut tx = self.pool.begin().await?;
        let id: i64 = sqlx::query_scalar("INSERT INTO projects (slug) VALUES ($1) RETURNING id")
            .bind(slug)
            .fetch_one(&mut *tx)
            .await?;
        let id = ProjectId::new(id).ok_or(DbError::Inconsistent("projects.id is not positive"))?;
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

    /// The project's tenant schema version (as recorded in meta).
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

    /// The status becomes `to` only if it is in `from`. `true` if it changed.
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

    /// Whether MCP write tools are enabled (off by default). `false` if the project does not exist.
    pub async fn project_mcp_writes(&self, id: ProjectId) -> Result<bool, DbError> {
        let row: Option<bool> = sqlx::query_scalar("SELECT mcp_writes FROM projects WHERE id = $1")
            .bind(id.get())
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.unwrap_or(false))
    }

    /// Enables / disables MCP write tools. `false` if the project does not exist.
    pub async fn set_project_mcp_writes(&self, id: ProjectId, on: bool) -> Result<bool, DbError> {
        let r =
            sqlx::query("UPDATE projects SET mcp_writes = $2, updated_at = now() WHERE id = $1")
                .bind(id.get())
                .bind(on)
                .execute(&self.pool)
                .await?;
        Ok(r.rows_affected() == 1)
    }

    /// The project's own CORS list; `None` if no list is set or the project does not exist.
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

    /// Writes the list (`None`: back to the global setting). `false` if the project does not exist.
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

    /// Writes the secret if missing and leaves it alone otherwise, so concurrent provisioning runs
    /// agree on one password. `true` if it wrote.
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

    /// `None` if the project does not exist.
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

    /// Stores the digest of a new key. `kind`: `pk` or `sk`; with `ttl` it expires.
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

    /// Revokes the key; `false` if the key does not exist or is already revoked.
    pub async fn revoke_api_key(&self, hash: &TokenHash) -> Result<bool, DbError> {
        let r = sqlx::query(
            "UPDATE api_keys SET revoked_at = now() WHERE key_hash = $1 AND revoked_at IS NULL",
        )
        .bind(hash.as_bytes().as_slice())
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Revokes a key by id (if the key itself has been lost).
    pub async fn revoke_api_key_id(&self, id: ApiKeyId) -> Result<bool, DbError> {
        let r = sqlx::query(
            "UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// A valid (not revoked, not expired) key; `None` otherwise.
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

    /// The project of the unrevoked key; `None` otherwise.
    /// Writes the new key in place of the old one; the old key expires after `overlap` (or keeps
    /// its earlier expiry if sooner). `None` if the old key is not valid.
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

    /// The project's keys, newest first (revoked ones included).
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

    /// Writes `last_used_at` for used keys in bulk (no write per request).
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

    /// Adds usage counters to today's (UTC) rows.
    pub async fn add_usage(&self, rows: &[(ProjectId, &'static str, i64)]) -> Result<(), DbError> {
        if rows.is_empty() {
            return Ok(());
        }
        let projects: Vec<i64> = rows.iter().map(|r| r.0.get()).collect();
        let metrics: Vec<&str> = rows.iter().map(|r| r.1).collect();
        let counts: Vec<i64> = rows.iter().map(|r| r.2).collect();
        // A deleted project's counter is silently dropped (JOIN), so an FK error does not lose the
        // whole batch.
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

    /// Counters for the last `days` days, newest first: (day `YYYY-MM-DD`, metric, count).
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

    /// Claims the idempotency record. `Begun` if a new record was written (or an old one older
    /// than 24 hours or whose lease expired 60 s ago); otherwise the existing record's state.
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
            // swept in between: the next attempt writes it again
            None => Idempotency::InFlight,
            Some((f, _, _)) if f != fingerprint => Idempotency::Mismatch,
            Some((_, Some(status), Some(body))) => Idempotency::Done { status, body },
            Some(_) => Idempotency::InFlight,
        })
    }

    /// Stores the response of a successful request.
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

    /// Deletes the record if the request failed: the client can retry with the same key.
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

    /// Deletes records older than 24 hours (at most `limit`). Returns the number deleted.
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

    /// Stores the digest of a new refresh token (periodic maintenance deletes expired ones).
    /// `family`: session id; the old token's on rotation, a new id on a new sign-in.
    /// `started_at`: when the session started (unix s), `None` for a new session.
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

    /// Uses the token once. `None` if missing, expired or already used.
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

    /// An unexpired token (even if used). An expired token cannot close anyone's session.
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

    /// Deletes the family's unused tokens (retry within the grace window: the successor carried
    /// by the earlier response is invalidated, leaving one live token in the family). Returns the
    /// number deleted.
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

    /// Deletes one of the user's sessions (all tokens in the family); `false` if there is none.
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

    /// The user's open sessions (in the given generation, newest first).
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

    /// Deletes the user's refresh tokens from generations older than `below_version`; current
    /// sessions opened in the meantime remain.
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

    /// Deletes at most `limit` expired refresh tokens; returns the number deleted.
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

    /// The project's active signing key `(kid, encrypted private key)`.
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

    /// Writes it if there is no active key; concurrent first requests agree on one key via
    /// `signing_key`.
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

    /// Number of encrypted secrets per master key version (`project_secrets` + `signing_keys`,
    /// retired signing keys included, + `webhooks`, `mfa_totp`, `oauth_providers`), in ascending
    /// version order.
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

    /// Rewraps every DEK wrapped with an older version in the ring using the active key; returns
    /// the number of rewrapped rows. The encrypted secrets do not change.
    ///
    /// Each batch (at most `batch` rows) is locked and written in its own transaction: if
    /// interrupted, every row is consistent with either the old or the new key, and the command
    /// can be run again. Rows wrapped with a version not in the ring are left alone
    /// ([`Self::master_key_usage`] shows them). If a row cannot be decrypted (the old key in the
    /// ring is wrong, the data is corrupt) the job stops at that batch; that batch's writes are
    /// rolled back and earlier batches stay.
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
                .ok_or(DbError::Inconsistent("project id is not positive"))?;
            let sealed = SealedSecret {
                master_key_id: *master_key_id,
                wrapped_dek: wrapped_dek.clone(),
                ciphertext: ciphertext.clone(),
            };
            let rewrapped = keys
                .rewrap(project, &sealed)
                .inspect_err(|e| {
                    tracing::error!(%project, table = table.name, error = %e, "DEK rewrap failed");
                })?
                .ok_or(DbError::Inconsistent(
                    "selected a row already on the active key",
                ))?;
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

    /// The project's migration lock (session-level advisory lock in `qala_meta`). The connection
    /// is detached from the pool: the lock is released automatically when the returned
    /// connection closes (drop included).
    pub async fn migration_lock(&self, id: ProjectId) -> Result<PgConnection, DbError> {
        let mut conn = self.pool.acquire().await?.detach();
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(id.get())
            .execute(&mut conn)
            .await?;
        Ok(conn)
    }

    /// Non-blocking [`MetaDb::migration_lock`]: `None` while a migration holds the lock.
    pub async fn try_migration_lock(&self, id: ProjectId) -> Result<Option<PgConnection>, DbError> {
        let mut conn = self.pool.acquire().await?.detach();
        let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(id.get())
            .fetch_one(&mut conn)
            .await?;
        Ok(got.then_some(conn))
    }

    pub(crate) fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }
}

/// A table holding envelope-encrypted secrets; rotation only writes `master_key_id` and
/// `wrapped_dek`. A row is found by `ctid` inside the transaction that locks it (it does not
/// change while locked).
struct SealedTable {
    name: &'static str,
    /// `$1`: old versions, `$2`: batch size. Columns: ctid, project, version, wrapped DEK,
    /// ciphertext.
    select: &'static str,
    /// `$1`: ctid, `$2`: new version, `$3`: new wrapped DEK.
    update: &'static str,
}

/// ctid, project, master key version, wrapped DEK, ciphertext.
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
    ProjectStatus::parse(s).ok_or(DbError::Inconsistent(
        "projects.status has an unknown value",
    ))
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

/// A refresh token row.
#[derive(Debug, Clone, PartialEq)]
pub struct RefreshToken {
    pub user: Uuid,
    pub token_version: i32,
    /// Session id.
    pub family: Uuid,
    /// When the session started (unix s).
    pub started_at: i64,
    /// If used, how many seconds ago.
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

/// An open session (times in unix s).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: Uuid,
    pub started_at: i64,
    pub last_refreshed_at: i64,
    pub expires_at: i64,
}

type ApiKeyRow = (Uuid, String, i64, Option<i64>, Option<i64>, Option<i64>);

/// A valid API key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyRecord {
    pub id: ApiKeyId,
    pub project: ProjectId,
    /// `pk` or `sk`.
    pub kind: String,
    /// Time left, if it expires.
    pub expires_in: Option<Duration>,
}

/// Result of `idempotency_begin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Idempotency {
    /// The record belongs to this request; process it, then call `finish` or `abort`.
    Begun,
    /// The same key was used with a different request (different body / path).
    Mismatch,
    /// The same request is still being processed.
    InFlight,
    /// The earlier response.
    Done { status: i16, body: String },
}

/// A key list row (times in unix s).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyInfo {
    pub id: ApiKeyId,
    pub kind: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
}
