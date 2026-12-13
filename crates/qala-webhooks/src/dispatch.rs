use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qala_db::envelope::open_project_secret;
use qala_db::{ClaimedDelivery, DbError, DeliveryResult, MasterKeys, MetaDb, SecretPurpose};
use tokio::sync::watch;

use crate::client::Client;
use crate::secret::{WebhookSecret, sign};

/// Kira: bu sürede sonuç yazılmazsa teslim yeniden alınır (istek zaman aşımından uzun).
pub const LEASE: Duration = Duration::from_secs(60);
/// Tek turda en çok bu kadar teslim, eşzamanlı gönderilir.
pub const BATCH: i64 = 32;
/// Kuyruk boşken bekleme.
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// `webhook_deliveries` kuyruğunu boşaltan işçi. Her süreç çalıştırabilir (`SKIP LOCKED`).
#[derive(Debug, Clone)]
pub struct Dispatcher {
    meta: MetaDb,
    keys: Arc<MasterKeys>,
    client: Client,
}

impl Dispatcher {
    pub fn new(meta: MetaDb, keys: Arc<MasterKeys>, client: Client) -> Self {
        Self { meta, keys, client }
    }

    /// Zamanı gelmiş teslimleri gönderir; gönderilen sayıyı döner.
    pub async fn run_once(&self) -> Result<usize, DbError> {
        let claimed = self.meta.claim_webhook_deliveries(LEASE, BATCH).await?;
        let n = claimed.len();
        let results = futures_util::future::join_all(claimed.iter().map(|d| self.deliver(d))).await;
        for (d, result) in claimed.iter().zip(results) {
            if let DeliveryResult::Failed { status, error } = &result {
                tracing::warn!(id = %d.id, webhook = %d.webhook_id, project = %d.project,
                    attempts = d.attempts, ?status, %error, "webhook teslim edilemedi");
            }
            if !self.meta.finish_webhook_delivery(d, &result).await? {
                tracing::debug!(id = %d.id, "teslim kirası başka işçiye geçmiş");
            }
        }
        Ok(n)
    }

    async fn deliver(&self, d: &ClaimedDelivery) -> DeliveryResult {
        let secret = match open_project_secret(
            &self.keys,
            d.project,
            SecretPurpose::WebhookSecret,
            &d.secret,
        ) {
            Ok(b) => WebhookSecret::from_bytes(b),
            Err(e) => {
                return DeliveryResult::Failed {
                    status: None,
                    error: format!("sır çözülemedi: {e}"),
                };
            }
        };
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let signature = sign(&secret, &d.id, ts, &d.payload);
        let ts = ts.to_string();
        let headers = [
            ("webhook-id", d.id.as_str()),
            ("webhook-timestamp", ts.as_str()),
            ("webhook-signature", signature.as_str()),
        ];
        match self.client.post(&d.url, &headers, d.payload.clone()).await {
            Ok(status) if (200..300).contains(&status) => DeliveryResult::Delivered { status },
            Ok(status) => DeliveryResult::Failed {
                status: Some(status),
                error: format!("HTTP {status}"),
            },
            Err(e) => DeliveryResult::Failed {
                status: None,
                error: e.to_string(),
            },
        }
    }

    /// İşçi döngüsü; `shutdown` `true` olunca döner (yarım teslim kira dolunca yeniden alınır).
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                return;
            }
            let busy = tokio::select! {
                _ = shutdown.changed() => return,
                r = self.run_once() => match r {
                    Ok(n) => n > 0,
                    Err(e) => {
                        tracing::warn!(error = %e, "webhook kuyruğu okunamadı");
                        false
                    }
                },
            };
            if busy {
                continue;
            }
            tokio::select! {
                _ = tokio::time::sleep(POLL_INTERVAL) => {}
                _ = shutdown.changed() => return,
            }
        }
    }
}
