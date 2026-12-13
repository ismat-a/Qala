use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qala_db::envelope::open_project_secret;
use qala_db::{ClaimedDelivery, DbError, DeliveryResult, MasterKeys, MetaDb, SecretPurpose};
use tokio::sync::watch;

use crate::client::Client;
use crate::secret::{WebhookSecret, sign};

/// Lease: if no result is written within this time, the delivery is claimed again (longer than
/// the request timeout).
pub const LEASE: Duration = Duration::from_secs(60);
/// At most this many deliveries per round, sent concurrently.
pub const BATCH: i64 = 32;
/// Wait time while the queue is empty.
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Worker that drains the `webhook_deliveries` queue. Any process may run it (`SKIP LOCKED`).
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

    /// Sends deliveries that are due; returns how many were sent.
    pub async fn run_once(&self) -> Result<usize, DbError> {
        let claimed = self.meta.claim_webhook_deliveries(LEASE, BATCH).await?;
        let n = claimed.len();
        let results = futures_util::future::join_all(claimed.iter().map(|d| self.deliver(d))).await;
        for (d, result) in claimed.iter().zip(results) {
            if let DeliveryResult::Failed { status, error } = &result {
                tracing::warn!(id = %d.id, webhook = %d.webhook_id, project = %d.project,
                    attempts = d.attempts, ?status, %error, "webhook delivery failed");
            }
            if !self.meta.finish_webhook_delivery(d, &result).await? {
                tracing::debug!(id = %d.id, "delivery lease passed to another worker");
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
                    error: format!("could not decrypt secret: {e}"),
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

    /// Worker loop; returns when `shutdown` becomes `true` (an unfinished delivery is claimed again
    /// when its lease expires).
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
                        tracing::warn!(error = %e, "could not read webhook queue");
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
