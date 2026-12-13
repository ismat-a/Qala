//! Outbox (`pending_ops`), worker, reconciler and recycle bin.

use std::sync::Arc;
use std::time::Duration;

use qala_db::{MasterKey, MasterKeys, OpKind, ProjectStatus};
use qala_jobs::{Outcome, Worker};
use qala_tenant::Provisioner;
use sqlx::Connection;

use crate::support::{TestMeta, admin_or_skip, mgmt_options, next_project_id};

async fn env(admin: &sqlx::postgres::PgConnectOptions) -> (TestMeta, Worker) {
    let meta = TestMeta::create(admin).await;
    let master = Arc::new(MasterKeys::single(MasterKey::from_bytes(1, &[9; 32])));
    let prov = Provisioner::new(mgmt_options(admin).await, meta.db.clone(), master);
    let worker = Worker::new(meta.db.clone(), prov);
    (meta, worker)
}

async fn exec(meta: &TestMeta, sql: &str) {
    let mut c = meta.conn().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
}

async fn database_exists(admin: &sqlx::postgres::PgConnectOptions, name: &str) -> bool {
    let mut c = sqlx::PgConnection::connect_with(admin).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_database WHERE datname = $1")
        .bind(name)
        .fetch_one(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    n == 1
}

#[tokio::test]
async fn outbox_provisions_recycles_restores_and_deletes() {
    let admin = admin_or_skip!();
    let (meta, worker) = env(&admin).await;
    let id = next_project_id();
    let db = format!("p_{}", id.get());
    meta.register_id(id, ProjectStatus::Provisioning).await;

    assert!(meta.db.enqueue_op(OpKind::Provision, id).await.unwrap());
    // a second op is not added while a live op of the same kind exists
    assert!(!meta.db.enqueue_op(OpKind::Provision, id).await.unwrap());

    let out = worker.drain_project(id).await.unwrap();
    assert!(matches!(out.as_slice(), [Outcome::Done(_)]), "{out:?}");
    assert_eq!(
        meta.db.project_status(id).await.unwrap(),
        Some(ProjectStatus::Active)
    );
    assert!(meta.db.list_ops().await.unwrap().is_empty());
    assert!(database_exists(&admin, &db).await);
    assert!(meta.db.inactive_projects(&[id]).await.unwrap().is_empty());

    // recycle bin: pools are closed (inactive), can be restored
    assert!(
        meta.db
            .soft_delete_project(id, Duration::from_secs(3600))
            .await
            .unwrap()
    );
    assert_eq!(meta.db.inactive_projects(&[id]).await.unwrap(), vec![id]);
    let listed = meta.db.list_projects().await.unwrap();
    let row = listed.iter().find(|p| p.id == id).unwrap();
    assert_eq!(row.status, ProjectStatus::SoftDeleted);
    assert!(row.deletes_in_secs.unwrap() > 3500);
    // the reconciler leaves it alone until it expires
    let r = worker.reconcile_once().await.unwrap().unwrap();
    assert_eq!(r.expired, 0);
    assert!(meta.db.restore_project(id).await.unwrap());
    assert!(!meta.db.restore_project(id).await.unwrap());
    assert_eq!(
        meta.db.project_status(id).await.unwrap(),
        Some(ProjectStatus::Active)
    );

    // an expired project is handed over to the delete flow
    assert!(
        meta.db
            .soft_delete_project(id, Duration::ZERO)
            .await
            .unwrap()
    );
    let r = worker.reconcile_once().await.unwrap().unwrap();
    assert_eq!(r.expired, 1);
    assert_eq!(
        meta.db.project_status(id).await.unwrap(),
        Some(ProjectStatus::Deleting)
    );
    let out = worker.drain_project(id).await.unwrap();
    assert!(matches!(out.as_slice(), [Outcome::Done(_)]), "{out:?}");
    assert_eq!(
        meta.db.project_status(id).await.unwrap(),
        Some(ProjectStatus::Deleted)
    );
    assert!(!database_exists(&admin, &db).await);
    assert!(
        !meta
            .db
            .soft_delete_project(id, Duration::ZERO)
            .await
            .unwrap()
    );

    meta.cleanup().await;
}

#[tokio::test]
async fn failing_op_backs_off_dead_letters_and_retries() {
    let admin = admin_or_skip!();
    let (meta, worker) = env(&admin).await;
    let id = next_project_id();
    // provisioning a `warming` project: not treated as invalid, it fails
    meta.register_id(id, ProjectStatus::Warming).await;
    assert!(meta.db.enqueue_op(OpKind::Provision, id).await.unwrap());
    exec(&meta, "UPDATE pending_ops SET max_attempts = 2").await;

    let first = worker.run_one(Some(id)).await.unwrap().unwrap();
    assert!(matches!(first, Outcome::Retry { .. }), "{first:?}");
    // backoff: not picked up again right away
    assert!(worker.run_one(Some(id)).await.unwrap().is_none());
    exec(&meta, "UPDATE pending_ops SET run_after = now()").await;
    let second = worker.run_one(Some(id)).await.unwrap().unwrap();
    assert!(matches!(second, Outcome::Dead { .. }), "{second:?}");

    let ops = meta.db.list_ops().await.unwrap();
    assert_eq!(ops.len(), 1);
    assert!(ops[0].dead);
    assert_eq!(ops[0].attempts, 2);
    assert!(ops[0].last_error.as_deref().unwrap().contains("warming"));
    assert_eq!(meta.db.op_counts().await.unwrap(), (0, 1));
    exec(&meta, "UPDATE pending_ops SET run_after = now()").await;
    assert!(worker.run_one(Some(id)).await.unwrap().is_none());

    // the reconciler does not duplicate a dead-lettered op
    exec(
        &meta,
        "UPDATE projects SET status = 'provisioning', updated_at = now() - interval '1 hour'",
    )
    .await;
    let r = worker.reconcile_once().await.unwrap().unwrap();
    assert_eq!(r.requeued, 0);

    // manual retry: attempts are reset, the op succeeds
    assert!(meta.db.retry_op(ops[0].id).await.unwrap());
    assert!(!meta.db.retry_op(ops[0].id).await.unwrap());
    let out = worker.drain_project(id).await.unwrap();
    assert!(matches!(out.as_slice(), [Outcome::Done(_)]), "{out:?}");

    meta.db.delete_project_now(id).await.unwrap();
    worker.drain_project(id).await.unwrap();
    meta.cleanup().await;
}

#[tokio::test]
async fn expired_lease_moves_the_op_and_fences_the_old_owner() {
    let admin = admin_or_skip!();
    let meta = TestMeta::create(&admin).await;
    let id = next_project_id();
    meta.register_id(id, ProjectStatus::Provisioning).await;
    meta.db.enqueue_op(OpKind::Provision, id).await.unwrap();

    let a = meta
        .db
        .claim_op(Duration::from_secs(60), Some(id))
        .await
        .unwrap()
        .unwrap();
    // a leased op is not handed to anyone else
    assert!(
        meta.db
            .claim_op(Duration::from_secs(60), None)
            .await
            .unwrap()
            .is_none()
    );
    exec(
        &meta,
        "UPDATE pending_ops SET locked_until = now() - interval '1 second'",
    )
    .await;
    let b = meta
        .db
        .claim_op(Duration::from_secs(60), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((b.id, b.attempts), (a.id, a.attempts + 1));
    // the old owner cannot write the result
    assert!(!meta.db.complete_op(&a).await.unwrap());
    assert!(!meta.db.fail_op(&a, "x").await.unwrap());
    assert!(meta.db.complete_op(&b).await.unwrap());

    meta.cleanup().await;
}

#[tokio::test]
async fn create_and_delete_write_their_ops_atomically() {
    let admin = admin_or_skip!();
    let meta = TestMeta::create(&admin).await;

    let id = meta.db.create_project("outbox-app").await.unwrap();
    let ops = meta.db.list_ops().await.unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(meta.db.op_counts().await.unwrap(), (1, 0));
    assert_eq!((ops[0].kind, ops[0].project), (OpKind::Provision, id));
    // the reconciler adds no op to a project that already has one
    assert_eq!(
        meta.db
            .reconcile(Duration::ZERO, qala_tenant::latest_version())
            .await
            .unwrap()
            .requeued,
        0
    );

    // delete before provisioning finishes: the provision op is cancelled, a delete op is added
    assert!(meta.db.delete_project_now(id).await.unwrap());
    assert!(!meta.db.delete_project_now(id).await.unwrap());
    let ops = meta.db.list_ops().await.unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].kind, OpKind::Deprovision);

    // a half-built project that lost its op is requeued by the reconciler
    exec(&meta, "DELETE FROM pending_ops").await;
    assert_eq!(
        meta.db
            .reconcile(Duration::ZERO, qala_tenant::latest_version())
            .await
            .unwrap()
            .requeued,
        1
    );

    meta.cleanup().await;
}

#[tokio::test]
async fn reconciler_has_a_single_leader() {
    let admin = admin_or_skip!();
    let meta = TestMeta::create(&admin).await;
    let first = meta.db.try_leader_lock().await.unwrap();
    assert!(first.is_some());
    assert!(meta.db.try_leader_lock().await.unwrap().is_none());
    drop(first);
    // the lock is released when the connection closes
    let mut again = None;
    for _ in 0..50 {
        again = meta.db.try_leader_lock().await.unwrap();
        if again.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(again.is_some());
    drop(again);
    meta.cleanup().await;
}

#[tokio::test]
async fn outdated_projects_are_migrated_in_the_background() {
    let admin = admin_or_skip!();
    let (meta, worker) = env(&admin).await;
    let id = next_project_id();
    meta.register_id(id, ProjectStatus::Provisioning).await;
    meta.db.enqueue_op(OpKind::Provision, id).await.unwrap();
    worker.drain_project(id).await.unwrap();

    // provisioning applies the latest version and records it in meta
    let latest = qala_tenant::latest_version();
    assert!(latest >= 1);
    assert_eq!(meta.db.schema_version(id).await.unwrap(), Some(latest));
    let tenant = admin.clone().database(&format!("p_{}", id.get()));
    let versions = || async {
        let mut c = sqlx::PgConnection::connect_with(&tenant).await.unwrap();
        let v: Vec<i32> =
            sqlx::query_scalar("SELECT version FROM qala.schema_migrations ORDER BY version")
                .fetch_all(&mut c)
                .await
                .unwrap();
        c.close().await.unwrap();
        v
    };
    assert_eq!(versions().await, (1..=latest).collect::<Vec<_>>());
    // the reconciler adds no op to an up-to-date project
    assert_eq!(worker.reconcile_once().await.unwrap().unwrap().outdated, 0);

    // a project left on an old version (e.g. a new Qala release was deployed)
    let mut c = sqlx::PgConnection::connect_with(&tenant).await.unwrap();
    sqlx::raw_sql(
        "DROP TABLE qala.exposed_tables; DELETE FROM qala.schema_migrations WHERE version = 1;",
    )
    .execute(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    meta.db.set_schema_version(id, 0).await.unwrap();

    let r = worker.reconcile_once().await.unwrap().unwrap();
    assert_eq!(r.outdated, 1);
    let out = worker.drain_project(id).await.unwrap();
    assert!(matches!(out.as_slice(), [Outcome::Done(_)]), "{out:?}");
    assert_eq!(meta.db.schema_version(id).await.unwrap(), Some(latest));
    assert_eq!(
        meta.db.project_status(id).await.unwrap(),
        Some(ProjectStatus::Active)
    );
    assert_eq!(versions().await, (1..=latest).collect::<Vec<_>>());
    // the table is back and the project roles can read it
    let mut c = sqlx::PgConnection::connect_with(&tenant).await.unwrap();
    let can: bool =
        sqlx::query_scalar("SELECT has_table_privilege($1, 'qala.exposed_tables', 'SELECT')")
            .bind(format!("p_{}_anon", id.get()))
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert!(can);
    c.close().await.unwrap();
    // idempotent: no versions left to apply
    assert_eq!(migrate_now(&meta, id).await, 0);

    meta.db.delete_project_now(id).await.unwrap();
    worker.drain_project(id).await.unwrap();
    meta.cleanup().await;
}

async fn migrate_now(meta: &TestMeta, id: qala_types::ProjectId) -> usize {
    let master = Arc::new(MasterKeys::single(MasterKey::from_bytes(1, &[9; 32])));
    let admin = crate::support::admin_options().unwrap();
    let prov = Provisioner::new(mgmt_options(&admin).await, meta.db.clone(), master);
    prov.migrate(id).await.unwrap()
}
