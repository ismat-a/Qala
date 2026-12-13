//! Meta database and pool registry: migrations, access, lazy opening, status, password
//! decryption, closing when idle.

use std::sync::Arc;
use std::time::Duration;

use qala_db::{
    Budget, CryptoError, Ctx, DbError, MasterKey, MasterKeys, PgSslMode, PoolRegistry,
    ProjectStatus, RegistryConfig, envelope,
};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection};

use crate::support::{TestMeta, TestProject, admin_or_skip, next_project_id};

fn master() -> MasterKeys {
    MasterKeys::single(MasterKey::from_bytes(1, &[42; 32]))
}

fn registry(
    admin: &PgConnectOptions,
    meta: &TestMeta,
    master: MasterKeys,
    idle: Duration,
) -> PoolRegistry {
    registry_with(admin, meta, master, idle, 100)
}

fn registry_with(
    admin: &PgConnectOptions,
    meta: &TestMeta,
    master: MasterKeys,
    idle: Duration,
    max_pools: usize,
) -> PoolRegistry {
    let config = RegistryConfig {
        host: admin.get_host().to_owned(),
        port: admin.get_port(),
        ssl_mode: PgSslMode::Disable,
        max_connections_per_pool: 2,
        max_pools,
        idle_after: idle,
    };
    PoolRegistry::new(meta.db.clone(), Arc::new(master), Budget::new(8), config)
}

async fn current_user(pool: &qala_db::TenantPool, p: &TestProject) -> String {
    let mut tx = pool.begin(&Ctx::anon(p.id)).await.unwrap();
    let u: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    u
}

#[tokio::test]
async fn meta_migrations_are_idempotent_and_closed_to_projects() {
    let admin = admin_or_skip!();
    let meta = TestMeta::create(&admin).await;
    meta.db.migrate().await.unwrap();

    let p = TestProject::create(&admin).await;
    meta.register(&p, ProjectStatus::Provisioning, None).await;
    assert_eq!(
        meta.db.project_status(p.id).await.unwrap(),
        Some(ProjectStatus::Provisioning)
    );

    // db_name is derived from the ID
    let mut c = PgConnection::connect_with(&admin.clone().database(meta.name()))
        .await
        .unwrap();
    let db_name: String = sqlx::query_scalar("SELECT db_name FROM projects WHERE id = $1")
        .bind(p.id.get())
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(db_name, p.name());
    c.close().await.unwrap();

    // a project role cannot connect to meta
    let err = PgConnection::connect_with(&p.login_options(meta.name()))
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501"),
        "{err}"
    );

    p.cleanup().await;
    meta.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_gets_share_one_pool() {
    let admin = admin_or_skip!();
    let meta = TestMeta::create(&admin).await;
    let p = TestProject::create(&admin).await;
    meta.register(&p, ProjectStatus::Active, Some(&master()))
        .await;
    let reg = Arc::new(registry(&admin, &meta, master(), Duration::from_secs(300)));

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let reg = reg.clone();
        let id = p.id;
        set.spawn(async move { reg.get(id).await.unwrap() });
    }
    let pools = set.join_all().await;
    assert!(pools.iter().all(|x| Arc::ptr_eq(x, &pools[0])));
    assert_eq!(reg.len(), 1);
    assert_eq!(
        current_user(&pools[0], &p).await,
        format!("{}_anon", p.name())
    );

    drop(pools);
    reg.evict(p.id).await;
    p.cleanup().await;
    meta.cleanup().await;
}

#[tokio::test]
async fn unknown_or_inactive_projects_leave_no_entry() {
    let admin = admin_or_skip!();
    let meta = TestMeta::create(&admin).await;
    let p = TestProject::create(&admin).await;
    meta.register(&p, ProjectStatus::Warming, Some(&master()))
        .await;
    let reg = registry(&admin, &meta, master(), Duration::from_secs(300));

    let missing = next_project_id();
    assert!(matches!(
        reg.get(missing).await,
        Err(DbError::ProjectNotFound(id)) if id == missing
    ));
    assert!(matches!(
        reg.get(p.id).await,
        Err(DbError::ProjectNotReady {
            status: ProjectStatus::Warming,
            ..
        })
    ));
    assert!(reg.is_empty());

    // errors are not cached: it opens once the project becomes active
    meta.set_status(p.id, ProjectStatus::Active).await;
    let pool = reg.get(p.id).await.unwrap();
    assert_eq!(current_user(&pool, &p).await, format!("{}_anon", p.name()));

    // recycle bin: even if done in another process, the periodic check closes the pool, 410
    assert_eq!(reg.evict_inactive().await.unwrap(), 0);
    assert!(
        meta.db
            .soft_delete_project(p.id, Duration::from_secs(3600))
            .await
            .unwrap()
    );
    assert_eq!(reg.evict_inactive().await.unwrap(), 1);
    assert!(pool.begin(&Ctx::anon(p.id)).await.is_err());
    assert!(matches!(reg.get(p.id).await, Err(DbError::ProjectGone(_))));
    assert!(reg.is_empty());
    assert!(meta.db.restore_project(p.id).await.unwrap());
    let pool = reg.get(p.id).await.unwrap();
    assert_eq!(current_user(&pool, &p).await, format!("{}_anon", p.name()));

    // deletion: the status changes, the pool leaves the registry and is closed
    meta.set_status(p.id, ProjectStatus::Deleting).await;
    reg.evict(p.id).await;
    assert!(pool.begin(&Ctx::anon(p.id)).await.is_err());
    assert!(matches!(
        reg.get(p.id).await,
        Err(DbError::ProjectNotFound(_))
    ));
    assert!(reg.is_empty());

    p.cleanup().await;
    meta.cleanup().await;
}

#[tokio::test]
async fn wrong_key_swapped_or_missing_secret_fails() {
    let admin = admin_or_skip!();
    let meta = TestMeta::create(&admin).await;
    let a = TestProject::create(&admin).await;
    let b = TestProject::create(&admin).await;
    let c = TestProject::create(&admin).await;
    meta.register(&a, ProjectStatus::Active, Some(&master()))
        .await;
    meta.register(&b, ProjectStatus::Active, Some(&master()))
        .await;
    meta.register(&c, ProjectStatus::Active, None).await;

    // same version number, different master key
    let wrong = registry(
        &admin,
        &meta,
        MasterKeys::single(MasterKey::from_bytes(1, &[7; 32])),
        Duration::from_secs(300),
    );
    assert!(matches!(
        wrong.get(a.id).await,
        Err(DbError::Crypto(CryptoError::Open))
    ));
    assert!(wrong.is_empty());

    // A's secret does not decrypt if copied into B's row
    let sealed_a = envelope::seal_login_password(&master(), a.id, &a.password()).unwrap();
    meta.put_secret(b.id, &sealed_a).await;
    let reg = registry(&admin, &meta, master(), Duration::from_secs(300));
    assert!(matches!(
        reg.get(b.id).await,
        Err(DbError::Crypto(CryptoError::Open))
    ));

    // an active project without a secret
    assert!(matches!(reg.get(c.id).await, Err(DbError::Inconsistent(_))));
    assert!(reg.is_empty());

    a.cleanup().await;
    b.cleanup().await;
    c.cleanup().await;
    meta.cleanup().await;
}

#[tokio::test]
async fn idle_pools_close_unless_held() {
    let admin = admin_or_skip!();
    let meta = TestMeta::create(&admin).await;
    let p = TestProject::create(&admin).await;
    meta.register(&p, ProjectStatus::Active, Some(&master()))
        .await;
    let reg = registry(&admin, &meta, master(), Duration::ZERO);

    let pool = reg.get(p.id).await.unwrap();
    current_user(&pool, &p).await;
    // not closed while someone holds it
    assert_eq!(reg.evict_idle().await, 0);
    assert_eq!(reg.len(), 1);

    let old = Arc::downgrade(&pool);
    drop(pool);
    assert_eq!(reg.evict_idle().await, 1);
    assert!(reg.is_empty());
    assert!(
        old.upgrade().is_none(),
        "a closed pool must not stay in memory"
    );

    // the next request opens a fresh pool
    let fresh = reg.get(p.id).await.unwrap();
    assert_eq!(current_user(&fresh, &p).await, format!("{}_anon", p.name()));
    drop(fresh);

    reg.evict(p.id).await;
    p.cleanup().await;
    meta.cleanup().await;
}

/// Open pool cap: when full the oldest idle pool is closed; with no idle pool, `Busy`.
#[tokio::test]
async fn pool_cap_evicts_oldest_idle_or_rejects() {
    let admin = admin_or_skip!();
    let meta = TestMeta::create(&admin).await;
    let a = TestProject::create(&admin).await;
    let b = TestProject::create(&admin).await;
    meta.register(&a, ProjectStatus::Active, Some(&master()))
        .await;
    meta.register(&b, ProjectStatus::Active, Some(&master()))
        .await;
    let reg = registry_with(&admin, &meta, master(), Duration::from_secs(300), 1);

    let pool_a = reg.get(a.id).await.unwrap();
    current_user(&pool_a, &a).await;
    // A is held: no room can be made for B
    assert!(matches!(reg.get(b.id).await, Err(DbError::Busy)));
    assert_eq!(reg.len(), 1);

    // once A is released, B takes its place
    let old = Arc::downgrade(&pool_a);
    drop(pool_a);
    let pool_b = reg.get(b.id).await.unwrap();
    assert_eq!(
        current_user(&pool_b, &b).await,
        format!("{}_anon", b.name())
    );
    assert_eq!(reg.len(), 1);
    assert!(
        old.upgrade().is_none(),
        "a closed pool must not stay in memory"
    );

    drop(pool_b);
    reg.evict(b.id).await;
    a.cleanup().await;
    b.cleanup().await;
    meta.cleanup().await;
}
