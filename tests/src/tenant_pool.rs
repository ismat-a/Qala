//! `TenantPool` / `ScopedTx`: roles, claims, connection hygiene, RLS, budget and project isolation.

use std::time::Duration;

use qala_db::{Budget, Ctx, DbError, Service};
use qala_types::{ApiKeyId, KeyId, ProjectId, UnixTime, UserId, VerifiedClaims};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::support::{TestProject, admin_or_skip};

fn user(n: u128) -> UserId {
    UserId::from_uuid(Uuid::from_u128(n))
}

fn authed(project: ProjectId, sub: UserId) -> Ctx<qala_db::Authed> {
    let claims = VerifiedClaims::from_verified_jwt(
        project,
        sub,
        1,
        KeyId::parse("k1").unwrap(),
        UnixTime::from_secs(i64::MAX),
    );
    Ctx::authed(project, claims).unwrap()
}

fn service(project: ProjectId) -> Ctx<Service> {
    let key = Service::from_verified_key(project, ApiKeyId::from_uuid(Uuid::from_u128(9)));
    Ctx::service(project, key).unwrap()
}

/// A query that returns a single value.
async fn scalar(tx: &mut qala_db::ScopedTx, sql: &'static str) -> String {
    sqlx::query_scalar(sql).fetch_one(tx.conn()).await.unwrap()
}

#[tokio::test]
async fn role_claims_and_limits_are_set_per_transaction() {
    let admin = admin_or_skip!();
    let p = TestProject::create(&admin).await;
    let pool = p.pool(2, Budget::new(4));
    let name = p.name();

    let mut tx = pool.begin(&Ctx::anon(p.id)).await.unwrap();
    assert_eq!(
        scalar(&mut tx, "SELECT current_user::text").await,
        format!("{name}_anon")
    );
    assert_eq!(
        scalar(
            &mut tx,
            "SELECT coalesce(current_setting('request.jwt.claims', true), '')"
        )
        .await,
        ""
    );
    assert_eq!(scalar(&mut tx, "SHOW statement_timeout").await, "8s");
    assert_eq!(scalar(&mut tx, "SHOW lock_timeout").await, "2s");
    tx.commit().await.unwrap();

    let ctx = authed(p.id, user(1));
    let mut tx = pool.begin(&ctx).await.unwrap();
    assert_eq!(
        scalar(&mut tx, "SELECT current_user::text").await,
        format!("{name}_user")
    );
    assert_eq!(
        scalar(
            &mut tx,
            "SELECT current_setting('request.jwt.claims')::jsonb ->> 'sub'"
        )
        .await,
        Uuid::from_u128(1).to_string()
    );
    tx.commit().await.unwrap();

    let mut tx = pool.begin(&service(p.id)).await.unwrap();
    assert_eq!(
        scalar(&mut tx, "SELECT current_user::text").await,
        format!("{name}_service")
    );
    tx.rollback().await.unwrap();

    pool.close().await;
    p.cleanup().await;
}

/// The CI rule from the design: after every request the connection has
/// `current_user = p_<id>_login` and empty claims.
#[tokio::test]
async fn connection_is_clean_after_every_request() {
    let admin = admin_or_skip!();
    let p = TestProject::create(&admin).await;
    let pool = p.pool(1, Budget::new(4));
    let login = format!("{}_login", p.name());
    let clean = (login.clone(), String::new());

    // commit
    let tx = pool.begin(&authed(p.id, user(1))).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(pool.probe_idle().await.unwrap(), clean);

    // rollback
    let tx = pool.begin(&authed(p.id, user(1))).await.unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(pool.probe_idle().await.unwrap(), clean);

    // dropped without commit
    let tx = pool.begin(&service(p.id)).await.unwrap();
    drop(tx);
    assert_eq!(pool.probe_idle().await.unwrap(), clean);

    // a transaction that ends in an error
    let mut tx = pool.begin(&authed(p.id, user(1))).await.unwrap();
    assert!(sqlx::query("SELECT 1/0").execute(tx.conn()).await.is_err());
    drop(tx);
    assert_eq!(pool.probe_idle().await.unwrap(), clean);

    // A connection dirtied at session level does not return to the pool, it is closed.
    let mut tx = pool.begin(&authed(p.id, user(1))).await.unwrap();
    sqlx::query("SELECT set_config('request.jwt.claims', '{\"sub\":\"x\"}', false)")
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(pool.probe_idle().await.unwrap(), clean);

    pool.close().await;
    p.cleanup().await;
}

#[tokio::test]
async fn rls_separates_users_and_anon_sees_nothing() {
    let admin = admin_or_skip!();
    let p = TestProject::create(&admin).await;
    let pool = p.pool(2, Budget::new(4));
    let (a, b) = (user(1), user(2));

    for (who, body) in [(a, "a1"), (a, "a2"), (b, "b1")] {
        let mut tx = pool.begin(&authed(p.id, who)).await.unwrap();
        sqlx::query("INSERT INTO public.notes (owner, body) VALUES ($1, $2)")
            .bind(who.as_uuid())
            .bind(body)
            .execute(tx.conn())
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // writing on behalf of someone else: WITH CHECK rejects it
    let mut tx = pool.begin(&authed(p.id, a)).await.unwrap();
    let err = sqlx::query("INSERT INTO public.notes (owner, body) VALUES ($1, 'x')")
        .bind(b.as_uuid())
        .execute(tx.conn())
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    drop(tx);

    const COUNT: &str = "SELECT count(*) FROM public.notes";
    let mut tx = pool.begin(&authed(p.id, a)).await.unwrap();
    let for_a: i64 = sqlx::query_scalar(COUNT)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    drop(tx);
    let mut tx = pool.begin(&Ctx::anon(p.id)).await.unwrap();
    let for_anon: i64 = sqlx::query_scalar(COUNT)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    drop(tx);
    let mut tx = pool.begin(&service(p.id)).await.unwrap();
    let for_service: i64 = sqlx::query_scalar(COUNT)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    drop(tx);
    assert_eq!((for_a, for_anon, for_service), (2, 0, 3));

    pool.close().await;
    p.cleanup().await;
}

#[tokio::test]
async fn dropped_transaction_rolls_back() {
    let admin = admin_or_skip!();
    let p = TestProject::create(&admin).await;
    let pool = p.pool(1, Budget::new(4));

    let mut tx = pool.begin(&service(p.id)).await.unwrap();
    sqlx::query("INSERT INTO public.notes (owner) VALUES ($1)")
        .bind(Uuid::from_u128(1))
        .execute(tx.conn())
        .await
        .unwrap();
    drop(tx);

    let mut db = p.admin_db().await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM public.notes")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(n, 0);
    db.close().await.unwrap();

    pool.close().await;
    p.cleanup().await;
}

#[tokio::test]
async fn budget_rejects_after_wait_and_returns_permit_on_drop() {
    let admin = admin_or_skip!();
    let p = TestProject::create(&admin).await;
    let budget = Budget::with_wait(1, Duration::from_millis(50));
    let pool = p.pool(2, budget.clone());

    let held = pool.begin(&Ctx::anon(p.id)).await.unwrap();
    assert!(matches!(
        pool.begin(&Ctx::anon(p.id)).await,
        Err(DbError::Busy)
    ));
    drop(held);
    assert_eq!(budget.available(), 1);
    pool.begin(&Ctx::anon(p.id))
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();

    pool.close().await;
    p.cleanup().await;
}

#[tokio::test]
async fn projects_are_isolated() {
    let admin = admin_or_skip!();
    let a = TestProject::create(&admin).await;
    let b = TestProject::create(&admin).await;

    // p_A_login cannot connect to the p_B database
    let err = PgConnection::connect_with(&a.login_options(&b.name()))
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501"),
        "{err}"
    );

    // A's context cannot be used in B's pool (without reaching the database)
    let pool_b = b.pool(1, Budget::new(1));
    assert!(matches!(
        pool_b.begin(&Ctx::anon(a.id)).await,
        Err(DbError::ProjectMismatch { .. })
    ));

    pool_b.close().await;
    a.cleanup().await;
    b.cleanup().await;
}
