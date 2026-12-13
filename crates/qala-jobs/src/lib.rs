//! Outbox işçisi ve uzlaştırıcı.
//!
//! İşler `pending_ops`'ta durur (bkz. `qala_db::ops`). Her süreç işçi çalıştırabilir: iş
//! `SKIP LOCKED` ile kiralandığı için iki işçi aynı işi almaz. Uzlaştırıcı ise tek liderde
//! (`pg_try_advisory_lock`) çalışır. İşler tekrar çalıştırılabilir (provisioning ve silme
//! adımları idempotent): kira dolup iş iki kez çalışsa da sonuç aynıdır.

use std::sync::Arc;
use std::time::Duration;

use qala_db::{DbError, MetaDb, Op, OpKind, PoolRegistry, ProjectStatus, Reconciled};
use qala_tenant::{Provisioner, TenantError};
use qala_types::ProjectId;
use tokio::sync::watch;

/// Kira süresi: kurulum bu sürede bitmezse iş başka işçiye geçer.
pub const DEFAULT_LEASE: Duration = Duration::from_secs(10 * 60);
/// Kuyruk boşken bekleme.
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Uzlaştırıcı turu aralığı.
pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(60);
/// Bu süreden yeni kayıtlara uzlaştırıcı dokunmaz.
pub const RECONCILE_GRACE: Duration = Duration::from_secs(60);

/// Bir işin sonucu.
#[derive(Debug)]
pub enum Outcome {
    Done(Op),
    /// İş artık geçersiz (proje bu arada silindi / kuruldu); kuyruktan çıkarıldı.
    Obsolete(Op),
    /// Hata; geri çekilmeyle yeniden denenecek.
    Retry {
        op: Op,
        error: String,
    },
    /// Deneme hakkı bitti: dead-letter.
    Dead {
        op: Op,
        error: String,
    },
    /// Kira bu arada başka işçiye geçti; sonuç yazılmadı.
    Lost(Op),
}

impl Outcome {
    pub fn op(&self) -> &Op {
        match self {
            Self::Done(op)
            | Self::Obsolete(op)
            | Self::Retry { op, .. }
            | Self::Dead { op, .. }
            | Self::Lost(op) => op,
        }
    }

    pub fn is_done(&self) -> bool {
        matches!(self, Self::Done(_) | Self::Obsolete(_))
    }
}

#[derive(Debug, Clone)]
pub struct Worker {
    meta: MetaDb,
    provisioner: Provisioner,
    /// Silmeden önce bu süreçteki havuz kapatılır (diğer süreçler `evict_inactive` ile kapatır).
    registry: Option<Arc<PoolRegistry>>,
    lease: Duration,
}

impl Worker {
    pub fn new(meta: MetaDb, provisioner: Provisioner) -> Self {
        Self {
            meta,
            provisioner,
            registry: None,
            lease: DEFAULT_LEASE,
        }
    }

    pub fn with_registry(mut self, registry: Arc<PoolRegistry>) -> Self {
        self.registry = Some(registry);
        self
    }

    pub fn with_lease(mut self, lease: Duration) -> Self {
        self.lease = lease;
        self
    }

    /// Zamanı gelmiş bir işi kiralayıp çalıştırır; iş yoksa `None`.
    pub async fn run_one(&self, project: Option<ProjectId>) -> Result<Option<Outcome>, DbError> {
        let Some(op) = self.meta.claim_op(self.lease, project).await? else {
            return Ok(None);
        };
        let result = self.execute(&op).await;
        let outcome = match result {
            Ok(fresh) => {
                if !self.meta.complete_op(&op).await? {
                    Outcome::Lost(op)
                } else if fresh {
                    Outcome::Done(op)
                } else {
                    Outcome::Obsolete(op)
                }
            }
            Err(e) => {
                let error = e.to_string();
                if self.meta.fail_op(&op, &error).await? {
                    tracing::error!(id = op.id, kind = %op.kind, project = %op.project, %error,
                        "iş dead-letter'a düştü; `qala jobs retry` ile yeniden denenebilir");
                    Outcome::Dead { op, error }
                } else {
                    tracing::warn!(id = op.id, kind = %op.kind, project = %op.project, %error,
                        attempts = op.attempts, "iş başarısız, yeniden denenecek");
                    Outcome::Retry { op, error }
                }
            }
        };
        Ok(Some(outcome))
    }

    /// Projenin şu an çalıştırılabilir işlerini sırayla çalıştırır (CLI: `project create`).
    /// Başarısız iş kuyrukta kalır; sonuçlar döner.
    pub async fn drain_project(&self, project: ProjectId) -> Result<Vec<Outcome>, DbError> {
        let mut out = Vec::new();
        while let Some(o) = self.run_one(Some(project)).await? {
            let stop = !o.is_done();
            out.push(o);
            if stop {
                break;
            }
        }
        Ok(out)
    }

    /// `Ok(false)`: iş geçersizdi (projenin durumu artık bu işi gerektirmiyor).
    async fn execute(&self, op: &Op) -> Result<bool, TenantError> {
        let r = match op.kind {
            OpKind::Provision => self.provisioner.provision(op.project).await,
            OpKind::Deprovision => {
                self.evict(op.project).await;
                self.provisioner.deprovision(op.project).await
            }
            OpKind::Migrate => {
                // `warming` sırasında bu süreç havuzu açık tutmasın (diğerleri 60 sn içinde kapatır).
                self.evict(op.project).await;
                self.provisioner.migrate(op.project).await.map(|_| ())
            }
        };
        match r {
            Ok(()) => Ok(true),
            // Kurulum işi silinmekte olan proje için, silme işi geri alınmış proje için.
            Err(TenantError::WrongState { status, .. }) if obsolete(op.kind, status) => {
                tracing::info!(id = op.id, kind = %op.kind, project = %op.project, %status,
                    "iş geçersiz, kuyruktan çıkarıldı");
                Ok(false)
            }
            Err(TenantError::NotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn evict(&self, project: ProjectId) {
        if let Some(registry) = &self.registry {
            registry.evict(project).await;
        }
    }

    /// Lider ise bir uzlaştırıcı turu çalıştırır; değilse `None`.
    pub async fn reconcile_once(&self) -> Result<Option<Reconciled>, DbError> {
        let Some(lock) = self.meta.try_leader_lock().await? else {
            return Ok(None);
        };
        let r = self
            .meta
            .reconcile(RECONCILE_GRACE, qala_tenant::latest_version())
            .await;
        drop(lock);
        let r = r?;
        if r.expired > 0 || r.requeued > 0 || r.outdated > 0 {
            tracing::info!(
                expired = r.expired,
                requeued = r.requeued,
                outdated = r.outdated,
                "uzlaştırıcı işleri kuyruğa ekledi"
            );
        }
        Ok(Some(r))
    }

    /// İşçi ve uzlaştırıcı döngüsü; `shutdown` `true` olunca eldeki işi bitirip döner.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        let mut reconcile = tokio::time::interval(RECONCILE_INTERVAL);
        reconcile.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            if *shutdown.borrow() {
                return;
            }
            tokio::select! {
                _ = reconcile.tick() => {
                    if let Err(e) = self.reconcile_once().await {
                        tracing::warn!(error = %e, "uzlaştırıcı turu başarısız");
                    }
                    continue;
                }
                _ = shutdown.changed() => return,
                r = self.run_one(None) => match r {
                    // İş vardı: kuyruk boşalana kadar beklemeden devam.
                    Ok(Some(_)) => continue,
                    Ok(None) => {}
                    Err(e) => tracing::warn!(error = %e, "iş kuyruğu okunamadı"),
                },
            }
            tokio::select! {
                _ = tokio::time::sleep(POLL_INTERVAL) => {}
                _ = shutdown.changed() => return,
            }
        }
    }
}

fn obsolete(kind: OpKind, status: ProjectStatus) -> bool {
    match kind {
        OpKind::Provision => matches!(
            status,
            ProjectStatus::SoftDeleted | ProjectStatus::Deleting | ProjectStatus::Deleted
        ),
        OpKind::Deprovision => matches!(
            status,
            ProjectStatus::Active | ProjectStatus::SoftDeleted | ProjectStatus::Provisioning
        ),
        // Kurulum zaten son sürümü uygular; silinen projenin şeması güncellenmez.
        OpKind::Migrate => matches!(
            status,
            ProjectStatus::Provisioning
                | ProjectStatus::SoftDeleted
                | ProjectStatus::Deleting
                | ProjectStatus::Deleted
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_superseded_ops_are_obsolete() {
        assert!(obsolete(OpKind::Provision, ProjectStatus::Deleting));
        assert!(!obsolete(OpKind::Provision, ProjectStatus::Warming));
        assert!(obsolete(OpKind::Deprovision, ProjectStatus::Active));
        assert!(!obsolete(OpKind::Deprovision, ProjectStatus::Warming));
    }
}
