//! Outbox (`pending_ops`) and recycle bin queries.
//!
//! The `qala-jobs` worker runs the jobs; only the queue itself lives here. A job is leased with
//! `FOR UPDATE SKIP LOCKED` (`locked_until`); if the worker crashes the lease expires and the job
//! moves to someone else. Every lease increments `attempts`, and that number also proves lease
//! ownership: a job whose lease expired and moved on cannot be completed by its old owner.

use std::fmt;
use std::time::Duration;

use qala_types::ProjectId;
use sqlx::{PgConnection, Postgres, Transaction};

use crate::error::DbError;
use crate::meta::{MetaDb, ProjectStatus};

/// The reconciler's leader lock (two-integer key space: does not clash with project locks).
const LEADER_LOCK: (i32, i32) = (0x71_61_6c_61, 1);
/// Maximum stored length of an error message.
const ERROR_MAX: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    /// Creates the roles and the `p_<id>` database (`provisioning` → `active`).
    Provision,
    /// Drops the database and roles (`deleting` → `deleted`).
    Deprovision,
    /// Applies the tenant system migrations (`active` → `warming` → `active`).
    Migrate,
}

impl OpKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Provision => "provision",
            Self::Deprovision => "deprovision",
            Self::Migrate => "migrate",
        }
    }

    fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "provision" => Ok(Self::Provision),
            "deprovision" => Ok(Self::Deprovision),
            "migrate" => Ok(Self::Migrate),
            _ => Err(DbError::Inconsistent(
                "pending_ops.kind has an unknown value",
            )),
        }
    }
}

impl fmt::Display for OpKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// id, kind, project, attempts, max attempts, dead-letter, last error, seconds left.
type OpRow = (i64, String, i64, i32, i32, bool, Option<String>, i64);

/// A leased job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Op {
    pub id: i64,
    pub kind: OpKind,
    pub project: ProjectId,
    /// Number of attempts, this lease included.
    pub attempts: i32,
    pub max_attempts: i32,
}

/// A queued job (for listing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpInfo {
    pub id: i64,
    pub kind: OpKind,
    pub project: ProjectId,
    pub attempts: i32,
    pub max_attempts: i32,
    pub dead: bool,
    pub last_error: Option<String>,
    /// Seconds until the next attempt (0 if past).
    pub due_in_secs: i64,
}

/// A project list row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectInfo {
    pub id: ProjectId,
    pub slug: String,
    pub status: ProjectStatus,
    /// While `soft_deleted`, the seconds left until permanent deletion.
    pub deletes_in_secs: Option<i64>,
}

/// What the reconciler did in one round.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Reconciled {
    /// Projects whose time ran out and were handed to the delete flow.
    pub expired: u64,
    /// Jobs requeued for half-finished projects that had no job.
    pub requeued: u64,
    /// `migrate` jobs added for projects with an outdated tenant schema.
    pub outdated: u64,
}

/// Reconciler leadership; the lock is released on drop (when the connection closes).
#[derive(Debug)]
pub struct LeaderLock {
    _conn: PgConnection,
}

pub(crate) async fn enqueue_in(
    tx: &mut Transaction<'_, Postgres>,
    kind: OpKind,
    project: ProjectId,
) -> Result<bool, DbError> {
    let done = sqlx::query(
        "INSERT INTO pending_ops (kind, project_id) VALUES ($1, $2)
         ON CONFLICT (kind, project_id) WHERE NOT dead DO NOTHING",
    )
    .bind(kind.as_str())
    .bind(project.get())
    .execute(&mut **tx)
    .await?;
    Ok(done.rows_affected() == 1)
}

fn truncate(s: &str) -> &str {
    if s.len() <= ERROR_MAX {
        return s;
    }
    let mut end = ERROR_MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Wait after attempt number `attempts`: 2^n seconds, at most 10 minutes.
pub fn backoff(attempts: i32) -> Duration {
    let exp = u32::try_from(attempts.clamp(1, 10)).unwrap_or(10);
    Duration::from_secs((1u64 << exp).min(600))
}

fn secs(d: Duration) -> f64 {
    d.as_secs_f64()
}

fn project_id(id: i64) -> Result<ProjectId, DbError> {
    ProjectId::new(id).ok_or(DbError::Inconsistent("project_id is not positive"))
}

impl MetaDb {
    /// Queues a job; does nothing if a live job of the same kind exists (`false`).
    pub async fn enqueue_op(&self, kind: OpKind, project: ProjectId) -> Result<bool, DbError> {
        let mut tx = self.pool().begin().await?;
        let added = enqueue_in(&mut tx, kind, project).await?;
        tx.commit().await?;
        Ok(added)
    }

    /// Leases a due job that no one holds (or whose lease expired).
    /// With `project`, only that project's jobs are considered.
    pub async fn claim_op(
        &self,
        lease: Duration,
        project: Option<ProjectId>,
    ) -> Result<Option<Op>, DbError> {
        let row: Option<(i64, String, i64, i32, i32)> = sqlx::query_as(
            "UPDATE pending_ops o
             SET attempts = o.attempts + 1,
                 locked_until = now() + make_interval(secs => $1),
                 updated_at = now()
             WHERE o.id = (
                 SELECT id FROM pending_ops
                 WHERE NOT dead AND run_after <= now()
                   AND (locked_until IS NULL OR locked_until < now())
                   AND ($2::bigint IS NULL OR project_id = $2)
                 ORDER BY run_after, id
                 LIMIT 1
                 FOR UPDATE SKIP LOCKED)
             RETURNING o.id, o.kind, o.project_id, o.attempts, o.max_attempts",
        )
        .bind(secs(lease))
        .bind(project.map(ProjectId::get))
        .fetch_optional(self.pool())
        .await?;
        row.map(|(id, kind, project, attempts, max_attempts)| {
            Ok(Op {
                id,
                kind: OpKind::parse(&kind)?,
                project: project_id(project)?,
                attempts,
                max_attempts,
            })
        })
        .transpose()
    }

    /// Deletes a leased job. `false` if the lease has meanwhile moved to someone else.
    pub async fn complete_op(&self, op: &Op) -> Result<bool, DbError> {
        let done = sqlx::query("DELETE FROM pending_ops WHERE id = $1 AND attempts = $2")
            .bind(op.id)
            .bind(op.attempts)
            .execute(self.pool())
            .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Records a failed attempt: requeued with backoff if attempts remain, otherwise moved to
    /// dead-letter. `true` if it went to dead-letter.
    pub async fn fail_op(&self, op: &Op, error: &str) -> Result<bool, DbError> {
        let dead = op.attempts >= op.max_attempts;
        sqlx::query(
            "UPDATE pending_ops
             SET locked_until = NULL, last_error = $3, dead = $4,
                 run_after = now() + make_interval(secs => $5), updated_at = now()
             WHERE id = $1 AND attempts = $2",
        )
        .bind(op.id)
        .bind(op.attempts)
        .bind(truncate(error))
        .bind(dead)
        .bind(secs(backoff(op.attempts)))
        .execute(self.pool())
        .await?;
        Ok(dead)
    }

    /// Job queue depth for metrics: (waiting or running, dead-letter).
    pub async fn op_counts(&self) -> Result<(i64, i64), DbError> {
        let counts: (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE NOT dead), count(*) FILTER (WHERE dead)
             FROM pending_ops",
        )
        .fetch_one(self.pool())
        .await?;
        Ok(counts)
    }

    /// All jobs (dead-letter included), oldest first.
    pub async fn list_ops(&self) -> Result<Vec<OpInfo>, DbError> {
        let rows: Vec<OpRow> = sqlx::query_as(
            "SELECT id, kind, project_id, attempts, max_attempts, dead, last_error,
                    greatest(0, ceil(extract(epoch FROM run_after - now())))::bigint
             FROM pending_ops ORDER BY id",
        )
        .fetch_all(self.pool())
        .await?;
        rows.into_iter()
            .map(
                |(id, kind, project, attempts, max_attempts, dead, last_error, due)| {
                    Ok(OpInfo {
                        id,
                        kind: OpKind::parse(&kind)?,
                        project: project_id(project)?,
                        attempts,
                        max_attempts,
                        dead,
                        last_error,
                        due_in_secs: due,
                    })
                },
            )
            .collect()
    }

    /// Returns a dead-letter job to the queue with its attempts reset. `false` if a live job of
    /// the same kind exists or the job is not in dead-letter.
    pub async fn retry_op(&self, id: i64) -> Result<bool, DbError> {
        let done = sqlx::query(
            "UPDATE pending_ops o
             SET dead = false, attempts = 0, run_after = now(), locked_until = NULL,
                 updated_at = now()
             WHERE o.id = $1 AND o.dead
               AND NOT EXISTS (SELECT 1 FROM pending_ops l
                               WHERE l.kind = o.kind AND l.project_id = o.project_id
                                 AND NOT l.dead)",
        )
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Moves the project to the recycle bin (`active` → `soft_deleted`). Running servers close
    /// the pool within a minute and return 410. `false`: the project is missing or not active.
    pub async fn soft_delete_project(
        &self,
        id: ProjectId,
        retention: Duration,
    ) -> Result<bool, DbError> {
        let done = sqlx::query(
            "UPDATE projects
             SET status = 'soft_deleted', delete_after = now() + make_interval(secs => $2),
                 updated_at = now()
             WHERE id = $1 AND status = 'active'",
        )
        .bind(id.get())
        .bind(secs(retention))
        .execute(self.pool())
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Restores a project from the recycle bin (`soft_deleted` → `active`).
    pub async fn restore_project(&self, id: ProjectId) -> Result<bool, DbError> {
        let done = sqlx::query(
            "UPDATE projects SET status = 'active', delete_after = NULL, updated_at = now()
             WHERE id = $1 AND status = 'soft_deleted'",
        )
        .bind(id.get())
        .execute(self.pool())
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Moves the project straight into the delete flow (`deleting` + a delete job, one
    /// transaction). For active, recycle-bin or half-provisioned projects; a provision job, if
    /// any, is cancelled.
    pub async fn delete_project_now(&self, id: ProjectId) -> Result<bool, DbError> {
        let mut tx = self.pool().begin().await?;
        let done = sqlx::query(
            "UPDATE projects SET status = 'deleting', delete_after = NULL, updated_at = now()
             WHERE id = $1 AND status IN ('provisioning', 'active', 'soft_deleted')",
        )
        .bind(id.get())
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Ok(false);
        }
        sqlx::query("DELETE FROM pending_ops WHERE project_id = $1 AND kind = 'provision'")
            .bind(id.get())
            .execute(&mut *tx)
            .await?;
        enqueue_in(&mut tx, OpKind::Deprovision, id).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Projects not deleted (excluding `deleted`), by id.
    pub async fn list_projects(&self) -> Result<Vec<ProjectInfo>, DbError> {
        let rows: Vec<(i64, String, String, Option<i64>)> = sqlx::query_as(
            "SELECT id, slug, status,
                    -- greatest() ignores NULL; must stay NULL if no deletion is scheduled.
                    CASE WHEN delete_after IS NOT NULL
                         THEN greatest(0, ceil(extract(epoch FROM delete_after - now())))::bigint
                    END
             FROM projects WHERE status <> 'deleted' ORDER BY id",
        )
        .fetch_all(self.pool())
        .await?;
        rows.into_iter()
            .map(|(id, slug, status, deletes)| {
                Ok(ProjectInfo {
                    id: project_id(id)?,
                    slug,
                    status: crate::meta::parse_status(&status)?,
                    deletes_in_secs: deletes,
                })
            })
            .collect()
    }

    /// Those of the given projects that are not active (missing ones included): close their pools.
    pub async fn inactive_projects(&self, ids: &[ProjectId]) -> Result<Vec<ProjectId>, DbError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let raw: Vec<i64> = ids.iter().map(|p| p.get()).collect();
        let active: Vec<i64> =
            sqlx::query_scalar("SELECT id FROM projects WHERE id = ANY($1) AND status = 'active'")
                .bind(&raw)
                .fetch_all(self.pool())
                .await?;
        Ok(ids
            .iter()
            .copied()
            .filter(|p| !active.contains(&p.get()))
            .collect())
    }

    /// One reconciler round (run by the leader):
    /// - expired `soft_deleted` projects become `deleting` and a delete job is added;
    /// - `provisioning` / `deleting` projects with no job at all (dead-letter included) get a job
    ///   (records created before the outbox, manually changed states);
    /// - active projects whose `schema_version` is below `tenant_version` get a `migrate` job
    ///   (this is how old projects are updated when a new version ships).
    ///
    /// `grace`: records newer than this are skipped (their job may be being written).
    pub async fn reconcile(
        &self,
        grace: Duration,
        tenant_version: i32,
    ) -> Result<Reconciled, DbError> {
        let mut tx = self.pool().begin().await?;
        let expired: Vec<i64> = sqlx::query_scalar(
            "UPDATE projects SET status = 'deleting', delete_after = NULL, updated_at = now()
             WHERE status = 'soft_deleted' AND delete_after <= now()
             RETURNING id",
        )
        .fetch_all(&mut *tx)
        .await?;
        for id in &expired {
            enqueue_in(&mut tx, OpKind::Deprovision, project_id(*id)?).await?;
        }
        let requeued = sqlx::query(
            "INSERT INTO pending_ops (kind, project_id)
             SELECT CASE p.status WHEN 'provisioning' THEN 'provision' ELSE 'deprovision' END, p.id
             FROM projects p
             WHERE p.status IN ('provisioning', 'deleting')
               AND p.updated_at < now() - make_interval(secs => $1)
               AND NOT EXISTS (SELECT 1 FROM pending_ops o WHERE o.project_id = p.id)
             ON CONFLICT (kind, project_id) WHERE NOT dead DO NOTHING",
        )
        .bind(secs(grace))
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let outdated = sqlx::query(
            "INSERT INTO pending_ops (kind, project_id)
             SELECT 'migrate', p.id FROM projects p
             WHERE p.status = 'active' AND p.schema_version < $1
               AND NOT EXISTS (SELECT 1 FROM pending_ops o
                               WHERE o.project_id = p.id AND o.kind = 'migrate')
             ON CONFLICT (kind, project_id) WHERE NOT dead DO NOTHING",
        )
        .bind(tenant_version)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(Reconciled {
            expired: expired.len() as u64,
            requeued,
            outdated,
        })
    }

    /// Tries to take reconciler leadership; `None` if another process is the leader.
    pub async fn try_leader_lock(&self) -> Result<Option<LeaderLock>, DbError> {
        let mut conn = self.pool().acquire().await?.detach();
        let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1, $2)")
            .bind(LEADER_LOCK.0)
            .bind(LEADER_LOCK.1)
            .fetch_one(&mut conn)
            .await?;
        Ok(got.then_some(LeaderLock { _conn: conn }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff(1), Duration::from_secs(2));
        assert_eq!(backoff(3), Duration::from_secs(8));
        assert_eq!(backoff(50), Duration::from_secs(600));
        assert_eq!(backoff(0), Duration::from_secs(2));
    }

    #[test]
    fn long_errors_are_cut_on_char_boundary() {
        let s = "ş".repeat(ERROR_MAX);
        let t = truncate(&s);
        assert!(t.len() <= ERROR_MAX);
        assert!(s.starts_with(t));
    }

    #[test]
    fn kind_roundtrip() {
        for k in [OpKind::Provision, OpKind::Deprovision, OpKind::Migrate] {
            assert_eq!(OpKind::parse(k.as_str()).unwrap(), k);
        }
        assert!(OpKind::parse("other").is_err());
    }
}
