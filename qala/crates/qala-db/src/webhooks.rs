//! Giden webhook kayıtları ve teslim kuyruğu (`qala_meta`).
//!
//! Olay, eşleşen her etkin uç nokta için bir teslim satırı olarak yazılır; işçi satırları
//! `SKIP LOCKED` ile kiralar (birden çok süreç aynı teslimi aynı anda göndermez) ve sonucu
//! [`MetaDb::finish_webhook_delivery`] ile yazar. Teslim en az bir kez yapılır: alıcı
//! `webhook-id` ile tekilleştirir.

use std::time::Duration;

use qala_types::ProjectId;
use uuid::Uuid;

use crate::envelope::SealedSecret;
use crate::error::DbError;
use crate::meta::MetaDb;

/// Bir teslimin en çok deneme sayısı; sonra `failed` olur (`qala webhooks replay` ile döner).
pub const MAX_ATTEMPTS: i32 = 8;
/// Denemeler arası bekleme (saniye): n. başarısız denemeden sonra `BACKOFF[n-1]`.
pub const BACKOFF: [i64; 7] = [5, 30, 120, 600, 1800, 3600, 10800];
/// Ardışık bu kadar başarısız denemede uç nokta askıya alınır (devre kesici).
pub const DISABLE_AFTER_FAILURES: i32 = 20;
/// Bu süreden eski teslim kayıtları silinir.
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

/// Gönderilmek üzere kiralanmış teslim.
#[derive(Clone)]
pub struct ClaimedDelivery {
    pub id: String,
    pub webhook_id: Uuid,
    pub project: ProjectId,
    pub url: String,
    pub payload: String,
    /// Bu deneme dahil.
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

/// Projenin veritabanındaki `qala.events` satırı.
#[derive(Debug, Clone)]
pub struct ProjectEvent {
    pub id: Uuid,
    pub event: String,
    pub data: serde_json::Value,
    /// Unix saniye (kesirli).
    pub created_at: f64,
}

/// Bir denemenin sonucu.
#[derive(Debug, Clone)]
pub enum DeliveryResult {
    /// 2xx yanıt.
    Delivered { status: u16 },
    /// 2xx dışı yanıt (`status`) ya da bağlantı hatası (`status` yok).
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

/// `n`. başarısız denemeden sonra bekleme; son eleman tekrar eder.
pub fn backoff_secs(attempts: i32) -> i64 {
    let i = usize::try_from(attempts.max(1) - 1).unwrap_or(0);
    BACKOFF[i.min(BACKOFF.len() - 1)]
}

impl MetaDb {
    /// Uç nokta kaydı; sır çağıranda [`crate::envelope::seal_project_secret`] ile mühürlenir.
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

    /// Uç noktayı ve teslim geçmişini siler.
    pub async fn delete_webhook(&self, project: ProjectId, id: Uuid) -> Result<bool, DbError> {
        let r = sqlx::query("DELETE FROM webhooks WHERE project_id = $1 AND id = $2")
            .bind(project.get())
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Askıya alınmış uç noktayı yeniden açar; bekleyen teslimler kaldığı yerden sürer.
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

    /// Olayı, ona abone etkin uç noktaların kuyruğuna yazar (`webhook` verilirse yalnızca
    /// ona, abonelikten bağımsız); yazılan teslim sayısını döner. Gövde Standard Webhooks
    /// biçimindedir: `{"type", "timestamp", "data"}`.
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

    /// Projenin veritabanından taşınan olayları eşleşen her uç nokta için kuyruğa yazar.
    /// Teslim kimliği olay ve uç noktadan türetilir: aynı olay yeniden taşınırsa (önceki taşıma
    /// silmeden önce kesildi) yeni teslim açılmaz.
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

    /// Etkin webhook'u olan projeler (olay taşıyıcısının düzenli taradığı).
    pub async fn projects_with_webhooks(&self) -> Result<Vec<ProjectId>, DbError> {
        let ids: Vec<i64> = sqlx::query_scalar(
            "SELECT DISTINCT w.project_id FROM webhooks w JOIN projects p ON p.id = w.project_id
             WHERE w.disabled_at IS NULL AND p.status = 'active'",
        )
        .fetch_all(self.pool())
        .await?;
        Ok(ids.into_iter().filter_map(ProjectId::new).collect())
    }

    /// Zamanı gelmiş en çok `limit` teslimi `lease` süresince kiralar; deneme sayısı artar.
    /// Kira dolarsa (süreç çöktü) teslim yeniden alınır.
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
                            .ok_or(DbError::Inconsistent("proje kimliği pozitif değil"))?,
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

    /// Denemenin sonucunu yazar. Kira bu arada başka işçiye geçtiyse (deneme sayısı değişti)
    /// hiçbir şey yazmaz ve `false` döner.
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

    /// Projenin son teslimleri, en yeni önce.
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

    /// Teslimi aynı kimlik ve gövdeyle hemen yeniden kuyruğa alır (deneme hakkı sıfırlanır).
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

    /// Saklama süresini aşan teslim kayıtlarını siler (en çok `limit`).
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
