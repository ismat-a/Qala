//! Outbox worker and reconciler.
//!
//! Jobs live in `pending_ops` (see `qala_db::ops`). Any process can run a worker: jobs are
//! leased with `SKIP LOCKED`, so two workers never take the same job. The reconciler runs on a
//! single leader (`pg_try_advisory_lock`). Jobs can be rerun (provisioning and delete steps are
//! idempotent): if a lease expires and a job runs twice, the result is the same.

use std::sync::Arc;
use std::time::Duration;

use qala_db::{DbError, MetaDb, Op, OpKind, PoolRegistry, ProjectStatus, Reconciled};
use qala_tenant::{Provisioner, TenantError};
use qala_types::ProjectId;
use tokio::sync::watch;

/// Lease duration: if provisioning does not finish in this time, the job moves to another worker.
pub const DEFAULT_LEASE: Duration = Duration::from_secs(10 * 60);
/// Wait while the queue is empty.
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Interval between reconciler rounds.
pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(60);
/// The reconciler does not touch records newer than this.
pub const RECONCILE_GRACE: Duration = Duration::from_secs(60);

/// The outcome of a job.
#[derive(Debug)]
pub enum Outcome {
    Done(Op),
    /// The job is obsolete (the project was deleted / provisioned meanwhile); removed from the
    /// queue.
    Obsolete(Op),
    /// Error; will be retried with backoff.
    Retry {
        op: Op,
        error: String,
    },
    /// Out of attempts: dead-letter.
    Dead {
        op: Op,
        error: String,
    },
    /// The lease moved to another worker meanwhile; the result was not recorded.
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
    /// Before deleting, this process's pool is closed (other processes close theirs via
    /// `evict_inactive`).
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

    /// Leases and runs a due job; `None` if there is none.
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
                        "job moved to dead-letter; it can be retried with `qala jobs retry`");
                    Outcome::Dead { op, error }
                } else {
                    tracing::warn!(id = op.id, kind = %op.kind, project = %op.project, %error,
                        attempts = op.attempts, "job failed, will be retried");
                    Outcome::Retry { op, error }
                }
            }
        };
        Ok(Some(outcome))
    }

    /// Runs the project's currently runnable jobs in order (CLI: `project create`).
    /// A failed job stays in the queue; returns the outcomes.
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

    /// `Ok(false)`: the job was obsolete (the project's state no longer needs it).
    async fn execute(&self, op: &Op) -> Result<bool, TenantError> {
        let r = match op.kind {
            OpKind::Provision => self.provisioner.provision(op.project).await,
            OpKind::Deprovision => {
                self.evict(op.project).await;
                self.provisioner.deprovision(op.project).await
            }
            OpKind::Migrate => {
                // Do not keep this process's pool open during `warming` (others close theirs within
                // 60 s).
                self.evict(op.project).await;
                self.provisioner.migrate(op.project).await.map(|_| ())
            }
        };
        match r {
            Ok(()) => Ok(true),
            // A provision job for a project being deleted, or a delete job for a restored project.
            Err(TenantError::WrongState { status, .. }) if obsolete(op.kind, status) => {
                tracing::info!(id = op.id, kind = %op.kind, project = %op.project, %status,
                    "job obsolete, removed from the queue");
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

    /// Runs one reconciler round if this process is the leader; `None` otherwise.
    pub async fn reconcile_once(&self) -> Result<Option<Reconciled>, DbError> {
        let Some(lock) = self.meta.try_leader_lock().await? else {
            return Ok(None);
        };
        let r = self
            .meta
            .reconcile(RECONCILE_GRACE, qala_tenant::latest_version())
            .await;
        // A migrator role left with LOGIN (or a live session) by a CLI that died mid-migration.
        match self.provisioner.close_stale_migrators().await {
            Ok(closed) if !closed.is_empty() => {
                tracing::warn!(projects = ?closed, "reconciler closed interrupted migrations");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "closing interrupted migrations failed"),
        }
        drop(lock);
        let r = r?;
        if r.expired > 0 || r.requeued > 0 || r.outdated > 0 {
            tracing::info!(
                expired = r.expired,
                requeued = r.requeued,
                outdated = r.outdated,
                "reconciler queued jobs"
            );
        }
        Ok(Some(r))
    }

    /// Worker and reconciler loop; when `shutdown` becomes `true` it finishes the current job and
    /// returns.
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
                        tracing::warn!(error = %e, "reconciler round failed");
                    }
                    continue;
                }
                _ = shutdown.changed() => return,
                r = self.run_one(None) => match r {
                    // There was a job: keep going without waiting until the queue is empty.
                    Ok(Some(_)) => continue,
                    Ok(None) => {}
                    Err(e) => tracing::warn!(error = %e, "could not read the job queue"),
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
        // Provisioning already applies the latest version; a deleted project's schema is not
        // updated.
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
