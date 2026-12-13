//! Multi-node operation (`qala_meta`): node registry, shared attempt counters and the
//! `qala_cluster` channel (cache invalidation; the triggers are in meta 0017).

use qala_types::ProjectId;
use sqlx::postgres::PgListener;
use uuid::Uuid;

use crate::error::DbError;
use crate::meta::MetaDb;

/// Cache invalidation channel.
pub const CHANNEL: &str = "qala_cluster";
/// A node with a heartbeat newer than this is considered alive.
pub const ALIVE_SECS: i64 = 30;

/// A `qala nodes` row.
#[derive(Debug, Clone)]
pub struct NodeView {
    pub id: Uuid,
    pub name: String,
    pub version: String,
    pub started_at: String,
    pub last_seen_secs: i64,
    pub alive: bool,
}

impl MetaDb {
    /// Node heartbeat; deletes records silent for an hour. Returns the live node count (min. 1).
    pub async fn node_heartbeat(
        &self,
        id: Uuid,
        name: &str,
        version: &str,
    ) -> Result<i64, DbError> {
        sqlx::query(
            "INSERT INTO nodes (id, name, version) VALUES ($1, $2, $3)
             ON CONFLICT (id) DO UPDATE SET last_seen = now()",
        )
        .bind(id)
        .bind(name)
        .bind(version)
        .execute(self.pool())
        .await?;
        sqlx::query("DELETE FROM nodes WHERE last_seen < now() - interval '1 hour'")
            .execute(self.pool())
            .await?;
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM nodes WHERE last_seen > now() - make_interval(secs => $1)",
        )
        .bind(ALIVE_SECS as f64)
        .fetch_one(self.pool())
        .await?;
        Ok(n.max(1))
    }

    /// The record is deleted on a clean shutdown.
    pub async fn node_leave(&self, id: Uuid) -> Result<(), DbError> {
        sqlx::query("DELETE FROM nodes WHERE id = $1")
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    pub async fn nodes(&self) -> Result<Vec<NodeView>, DbError> {
        let rows: Vec<(Uuid, String, String, String, i64)> = sqlx::query_as(
            "SELECT id, name, version,
                    to_char(started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                    extract(epoch FROM now() - last_seen)::int8
             FROM nodes ORDER BY started_at",
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, name, version, started_at, s)| NodeView {
                id,
                name,
                version,
                started_at,
                last_seen_secs: s,
                alive: s < ALIVE_SECS,
            })
            .collect())
    }

    /// One attempt on a shared counter. Past `max` in the window, the seconds left (at least 1).
    pub async fn rate_hit(
        &self,
        key: &[u8; 32],
        max: u32,
        window_secs: u64,
    ) -> Result<Option<u32>, DbError> {
        let (hits, left): (i32, f64) = sqlx::query_as(
            "INSERT INTO rate_counters (key, hits, reset_at)
             VALUES ($1, 1, now() + make_interval(secs => $2))
             ON CONFLICT (key) DO UPDATE SET
               hits = CASE WHEN rate_counters.reset_at <= now() THEN 1
                           ELSE rate_counters.hits + 1 END,
               reset_at = CASE WHEN rate_counters.reset_at <= now() THEN EXCLUDED.reset_at
                               ELSE rate_counters.reset_at END
             RETURNING hits, extract(epoch FROM reset_at - now())::float8",
        )
        .bind(&key[..])
        .bind(window_secs as f64)
        .fetch_one(self.pool())
        .await?;
        if i64::from(hits) > i64::from(max) {
            // Attempts over the limit are not counted: the lockout window does not grow and the
            // counter does not overflow.
            sqlx::query("UPDATE rate_counters SET hits = hits - 1 WHERE key = $1")
                .bind(&key[..])
                .execute(self.pool())
                .await?;
            return Ok(Some(left.ceil().max(1.0) as u32));
        }
        Ok(None)
    }

    /// Gives the attempt back if it should not count (infrastructure error).
    pub async fn rate_refund(&self, key: &[u8; 32]) -> Result<(), DbError> {
        sqlx::query("UPDATE rate_counters SET hits = greatest(hits - 1, 0) WHERE key = $1")
            .bind(&key[..])
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// The counter is reset after a successful attempt.
    pub async fn rate_reset(&self, key: &[u8; 32]) -> Result<(), DbError> {
        sqlx::query("DELETE FROM rate_counters WHERE key = $1")
            .bind(&key[..])
            .execute(self.pool())
            .await?;
        Ok(())
    }

    pub async fn delete_expired_rate_counters(&self, limit: i64) -> Result<u64, DbError> {
        let r = sqlx::query(
            "DELETE FROM rate_counters WHERE key IN
               (SELECT key FROM rate_counters WHERE reset_at < now() LIMIT $1)",
        )
        .bind(limit)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected())
    }

    /// Broadcast on the channel (e.g. a user's sign-out version changed).
    pub async fn cluster_notify(
        &self,
        kind: &str,
        project: ProjectId,
        user: Option<Uuid>,
    ) -> Result<(), DbError> {
        let payload = serde_json::json!({"k": kind, "p": project.get(), "u": user}).to_string();
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CHANNEL)
            .bind(payload)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// A connection listening on the channel (separate from the pool, long-lived).
    ///
    /// The listener opens its own connection; it does not permanently hold one of the meta
    /// pool's few connections.
    pub async fn cluster_listener(&self) -> Result<PgListener, DbError> {
        let opts = (*self.pool().connect_options()).clone();
        let own = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy_with(opts);
        let mut l = PgListener::connect_with(&own).await?;
        l.listen(CHANNEL).await?;
        Ok(l)
    }
}
