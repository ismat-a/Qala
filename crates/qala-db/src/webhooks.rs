//! Outgoing webhook records and the delivery queue (`qala_meta`).
//!
//! An event is written as one delivery row per matching enabled endpoint; the worker leases rows
//! with `SKIP LOCKED` (several processes never send the same delivery at once) and records the
//! result with [`MetaDb::finish_webhook_delivery`]. Delivery is at least once: the receiver
//! deduplicates by `webhook-id`.

use std::time::Duration;

use qala_types::ProjectId;
use uuid::Uuid;

use crate::envelope::SealedSecret;
use crate::error::DbError;
use crate::meta::MetaDb;

/// Maximum attempts per delivery; then it becomes `failed` (`qala webhooks replay` brings it
/// back).
pub const MAX_ATTEMPTS: i32 = 8;
/// Wait between attempts (seconds): `BACKOFF[n-1]` after the n-th failed attempt.
pub const BACKOFF: [i64; 7] = [5, 30, 120, 600, 1800, 3600, 10800];
/// After this many consecutive failed attempts the endpoint is suspended (circuit breaker).
pub const DISABLE_AFTER_FAILURES: i32 = 20;
/// Delivery records older than this are deleted.
pub const RETENTION_DAYS: i32 = 14;

#[derive(Debug, Clone)]
pub struct WebhookInfo {
    pub id: Uuid,
    pub url: String,
    pub events: Vec<String>,
    pub failures: i32,
    pub disabled_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct DeliveryInfo {
    pub id: String,
    pub webhook_id: Uuid,
    pub event: String,
    pub status: String,
    pub attempts: i32,
    pub last_status: Option<i32>,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub next_attempt_at: i64,
}

/// A delivery leased for sending.
#[derive(Clone)]
pub struct ClaimedDelivery {
    pub id: String,
    pub webhook_id: Uuid,
    pub project: ProjectId,
    pub url: String,
    pub payload: String,
    /// Including this attempt.
    pub attempts: i32,
    pub secret: SealedSecret,
}

impl std::fmt::Debug for ClaimedDelivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimedDelivery")
            .field("id", &self.id)
            .field("webhook_id", &self.webhook_id)
            .field("project", &self.project)
            .field("attempts", &self.attempts)
            .finish_non_exhaustive()
    }
}

/// A `qala.events` row from the project's database.
#[derive(Debug, Clone)]
pub struct ProjectEvent {
    pub id: Uuid,
    pub event: String,
    pub data: serde_json::Value,
    /// Unix seconds (fractional).
    pub created_at: f64,
}

/// The result of one attempt.
#[derive(Debug, Clone)]
pub enum DeliveryResult {
    /// A 2xx response.
    Delivered { status: u16 },
    /// A non-2xx response (`status`) or a connection error (no `status`).
    Failed { status: Option<u16>, error: String },
}

type WebhookRow = (Uuid, String, Vec<String>, i32, Option<i64>, i64);
type DeliveryRow = (
    String,
    Uuid,
    String,
    String,
    i32,
    Option<i32>,
    Option<String>,
    i64,
    i64,
);
type ClaimRow = (
    String,
    Uuid,
    String,
    i32,
    i64,
    String,
    i16,
    Vec<u8>,
    Vec<u8>,
);

/// Wait after the `n`-th failed attempt; the last element repeats.
pub fn backoff_secs(attempts: i32) -> i64 {
    let i = usize::try_from(attempts.max(1) - 1).unwrap_or(0);
    BACKOFF[i.min(BACKOFF.len() - 1)]
}

impl MetaDb {
    /// An endpoint record; the caller seals the secret with
    /// [`crate::envelope::seal_project_secret`].
    pub async fn create_webhook(
        &self,
        project: ProjectId,
        url: &str,
        events: &[String],
        secret: &SealedSecret,
    ) -> Result<Uuid, DbError> {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO webhooks (id, project_id, url, events, master_key_id, wrapped_dek, secret)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(project.get())
        .bind(url)
        .bind(events)
        .bind(secret.master_key_id)
        .bind(&secret.wrapped_dek)
        .bind(&secret.ciphertext)
        .execute(self.pool())
        .await?;
        Ok(id)
    }

    pub async fn list_webhooks(&self, project: ProjectId) -> Result<Vec<WebhookInfo>, DbError> {
        let rows: Vec<WebhookRow> = sqlx::query_as(
            "SELECT id, url, events, failures, EXTRACT(EPOCH FROM disabled_at)::int8,
                    EXTRACT(EPOCH FROM created_at)::int8
             FROM webhooks WHERE project_id = $1 ORDER BY created_at",
        )
        .bind(project.get())
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, url, events, failures, disabled_at, created_at)| WebhookInfo {
                    id,
                    url,
                    events,
                    failures,
                    disabled_at,
                    created_at,
                },
            )
            .collect())
    }

    /// Deletes the endpoint and its delivery history.
    pub async fn delete_webhook(&self, project: ProjectId, id: Uuid) -> Result<bool, DbError> {
        let r = sqlx::query("DELETE FROM webhooks WHERE project_id = $1 AND id = $2")
            .bind(project.get())
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Re-enables a suspended endpoint; pending deliveries resume where they left off.
    pub async fn enable_webhook(&self, project: ProjectId, id: Uuid) -> Result<bool, DbError> {
        let r = sqlx::query(
            "UPDATE webhooks SET disabled_at = NULL, failures = 0
             WHERE project_id = $1 AND id = $2",
        )
        .bind(project.get())
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Queues the event for the enabled endpoints subscribed to it (with `webhook`, only that
    /// one, regardless of subscriptions); returns the number of deliveries written. The body is
    /// in Standard Webhooks format: `{"type", "timestamp", "data"}`.
    pub async fn enqueue_webhook_event(
        &self,
        project: ProjectId,
        event: &str,
        data: &serde_json::Value,
        webhook: Option<Uuid>,
    ) -> Result<u64, DbError> {
        let r = sqlx::query(
            r#"INSERT INTO webhook_deliveries (id, webhook_id, event, payload)
               SELECT 'msg_' || replace(gen_random_uuid()::text, '-', ''), w.id, $2,
                      json_build_object(
                          'type', $2::text,
                          'timestamp', to_char(now() AT TIME ZONE 'UTC',
                                               'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
                          'data', $3::jsonb)::text
               FROM webhooks w
               WHERE w.project_id = $1 AND w.disabled_at IS NULL
                 AND CASE WHEN $4::uuid IS NULL THEN $2 = ANY (w.events) OR '*' = ANY (w.events)
                          ELSE w.id = $4 END"#,
        )
        .bind(project.get())
        .bind(event)
        .bind(data)
        .bind(webhook)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected())
    }

    /// Queues events moved over from the project's database for each matching endpoint.
    /// The delivery id is derived from the event and endpoint: if the same event is moved again
    /// (the previous move was cut off before deleting), no new delivery is created.
    pub async fn enqueue_project_events(
        &self,
        project: ProjectId,
        events: &[ProjectEvent],
    ) -> Result<u64, DbError> {
        if events.is_empty() {
            return Ok(0);
        }
        let ids: Vec<Uuid> = events.iter().map(|e| e.id).collect();
        let names: Vec<&str> = events.iter().map(|e| e.event.as_str()).collect();
        let data: Vec<&serde_json::Value> = events.iter().map(|e| &e.data).collect();
        let at: Vec<f64> = events.iter().map(|e| e.created_at).collect();
        let r = sqlx::query(
            r#"INSERT INTO webhook_deliveries (id, webhook_id, event, payload)
               SELECT 'msg_' || md5(e.id::text || ':' || w.id::text), w.id, e.event,
                      json_build_object(
                          'type', e.event,
                          'timestamp', to_char(to_timestamp(e.at) AT TIME ZONE 'UTC',
                                               'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
                          'data', e.data)::text
               FROM unnest($2::uuid[], $3::text[], $4::jsonb[], $5::float8[])
                    AS e (id, event, data, at)
               JOIN webhooks w ON w.project_id = $1 AND w.disabled_at IS NULL
                              AND (e.event = ANY (w.events) OR '*' = ANY (w.events))
               ON CONFLICT (id) DO NOTHING"#,
        )
        .bind(project.get())
        .bind(&ids)
        .bind(&names)
        .bind(&data)
        .bind(&at)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected())
    }

    /// Projects with an enabled webhook (scanned regularly by the event mover).
    pub async fn projects_with_webhooks(&self) -> Result<Vec<ProjectId>, DbError> {
        let ids: Vec<i64> = sqlx::query_scalar(
            "SELECT DISTINCT w.project_id FROM webhooks w JOIN projects p ON p.id = w.project_id
             WHERE w.disabled_at IS NULL AND p.status = 'active'",
        )
        .fetch_all(self.pool())
        .await?;
        Ok(ids.into_iter().filter_map(ProjectId::new).collect())
    }

    /// Leases at most `limit` due deliveries for `lease`; the attempt count goes up.
    /// If the lease expires (the process crashed) the delivery is picked up again.
    pub async fn claim_webhook_deliveries(
        &self,
        lease: Duration,
        limit: i64,
    ) -> Result<Vec<ClaimedDelivery>, DbError> {
        let rows: Vec<ClaimRow> = sqlx::query_as(
            "WITH c AS (
                 SELECT d.id FROM webhook_deliveries d JOIN webhooks w ON w.id = d.webhook_id
                 WHERE d.status = 'pending' AND d.next_attempt_at <= now()
                   AND w.disabled_at IS NULL
                 ORDER BY d.next_attempt_at
                 LIMIT $2
                 FOR UPDATE OF d SKIP LOCKED
             ), u AS (
                 UPDATE webhook_deliveries d
                 SET attempts = d.attempts + 1,
                     next_attempt_at = now() + make_interval(secs => $1)
                 FROM c WHERE d.id = c.id
                 RETURNING d.id, d.webhook_id, d.payload, d.attempts
             )
             SELECT u.id, u.webhook_id, u.payload, u.attempts, w.project_id, w.url,
                    w.master_key_id, w.wrapped_dek, w.secret
             FROM u JOIN webhooks w ON w.id = u.webhook_id",
        )
        .bind(lease.as_secs_f64())
        .bind(limit.max(1))
        .fetch_all(self.pool())
        .await?;
        rows.into_iter()
            .map(
                |(id, webhook_id, payload, attempts, project, url, mk, wrapped, secret)| {
                    Ok(ClaimedDelivery {
                        id,
                        webhook_id,
                        project: ProjectId::new(project)
                            .ok_or(DbError::Inconsistent("project id is not positive"))?,
                        url,
                        payload,
                        attempts,
                        secret: SealedSecret {
                            master_key_id: mk,
                            wrapped_dek: wrapped,
                            ciphertext: secret,
                        },
                    })
                },
            )
            .collect()
    }

    /// Records the result of the attempt. If the lease has meanwhile moved to another worker
    /// (the attempt count changed) it writes nothing and returns `false`.
    pub async fn finish_webhook_delivery(
        &self,
        d: &ClaimedDelivery,
        result: &DeliveryResult,
    ) -> Result<bool, DbError> {
        let mut tx = self.pool().begin().await?;
        let (ok, status, error) = match result {
            DeliveryResult::Delivered { status } => (true, Some(i32::from(*status)), None),
            DeliveryResult::Failed { status, error } => (
                false,
                status.map(i32::from),
                Some(error.chars().take(500).collect::<String>()),
            ),
        };
        let written = sqlx::query(
            "UPDATE webhook_deliveries SET
                 status = CASE WHEN $3 THEN 'delivered'
                               WHEN attempts >= $6 THEN 'failed' ELSE 'pending' END,
                 delivered_at = CASE WHEN $3 THEN now() END,
                 next_attempt_at = CASE WHEN $3 THEN next_attempt_at
                                        ELSE now() + make_interval(secs => $7) END,
                 last_status = $4, last_error = $5
             WHERE id = $1 AND attempts = $2 AND status = 'pending'",
        )
        .bind(&d.id)
        .bind(d.attempts)
        .bind(ok)
        .bind(status)
        .bind(error)
        .bind(MAX_ATTEMPTS)
        .bind(backoff_secs(d.attempts) as f64)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if !written {
            return Ok(false);
        }
        if ok {
            sqlx::query("UPDATE webhooks SET failures = 0 WHERE id = $1 AND failures <> 0")
                .bind(d.webhook_id)
                .execute(&mut *tx)
                .await?;
        } else {
            sqlx::query(
                "UPDATE webhooks SET failures = failures + 1,
                     disabled_at = CASE WHEN failures + 1 >= $2 THEN coalesce(disabled_at, now())
                                        ELSE disabled_at END
                 WHERE id = $1",
            )
            .bind(d.webhook_id)
            .bind(DISABLE_AFTER_FAILURES)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// The project's recent deliveries, newest first.
    pub async fn list_webhook_deliveries(
        &self,
        project: ProjectId,
        webhook: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<DeliveryInfo>, DbError> {
        let rows: Vec<DeliveryRow> = sqlx::query_as(
            "SELECT d.id, d.webhook_id, d.event, d.status, d.attempts, d.last_status, d.last_error,
                    EXTRACT(EPOCH FROM d.created_at)::int8,
                    EXTRACT(EPOCH FROM d.next_attempt_at)::int8
             FROM webhook_deliveries d JOIN webhooks w ON w.id = d.webhook_id
             WHERE w.project_id = $1 AND ($2::uuid IS NULL OR w.id = $2)
             ORDER BY d.created_at DESC, d.id LIMIT $3",
        )
        .bind(project.get())
        .bind(webhook)
        .bind(limit.max(1))
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(
                    id,
                    webhook_id,
                    event,
                    status,
                    attempts,
                    last_status,
                    last_error,
                    created_at,
                    next_attempt_at,
                )| DeliveryInfo {
                    id,
                    webhook_id,
                    event,
                    status,
                    attempts,
                    last_status,
                    last_error,
                    created_at,
                    next_attempt_at,
                },
            )
            .collect())
    }

    /// Requeues the delivery right away with the same id and body (attempts are reset).
    pub async fn replay_webhook_delivery(
        &self,
        project: ProjectId,
        id: &str,
    ) -> Result<bool, DbError> {
        let r = sqlx::query(
            "UPDATE webhook_deliveries d SET status = 'pending', attempts = 0,
                 next_attempt_at = now(), delivered_at = NULL
             FROM webhooks w
             WHERE w.id = d.webhook_id AND w.project_id = $1 AND d.id = $2",
        )
        .bind(project.get())
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Deletes delivery records past the retention period (at most `limit`).
    pub async fn delete_old_webhook_deliveries(&self, limit: i64) -> Result<u64, DbError> {
        let r = sqlx::query(
            "DELETE FROM webhook_deliveries WHERE id IN (
                 SELECT id FROM webhook_deliveries
                 WHERE created_at < now() - make_interval(days => $1)
                 LIMIT $2)",
        )
        .bind(RETENTION_DAYS)
        .bind(limit.max(1))
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_then_holds() {
        assert_eq!(backoff_secs(1), 5);
        assert_eq!(backoff_secs(2), 30);
        assert_eq!(backoff_secs(7), 10800);
        assert_eq!(backoff_secs(50), 10800);
        assert_eq!(backoff_secs(0), 5);
    }
}
