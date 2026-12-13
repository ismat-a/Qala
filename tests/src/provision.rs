//! `qala-tenant` provisioning: the designed roles and database while the management role is not
//! a superuser; rerunning, repairing a half-finished setup, deletion.

use std::sync::Arc;
use std::time::Duration;

use qala_db::{
    Budget, Ctx, MasterKey, MasterKeys, PgSslMode, PoolRegistry, ProjectStatus, RegistryConfig,
    Service, envelope,
};
use qala_tenant::{Provisioner, TenantError};
use qala_types::secret::{ExposeSecret, SecretString};
use qala_types::{ApiKeyId, KeyId, ProjectId, UnixTime, UserId, VerifiedClaims};
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, Connection, PgConnection};
use uuid::Uuid;

use crate::support::{TestMeta, admin_or_skip, mgmt_options, next_project_id};

struct Env {
    admin: PgConnectOptions,
    mgmt: PgConnectOptions,
    meta: TestMeta,
    master: Arc<MasterKeys>,
    prov: Provisioner,
}

impl Env {
    async fn new(admin: PgConnectOptions) -> Self {
        let meta = TestMeta::create(&admin).await;
        let mgmt = mgmt_options(&admin).await;
        let master = Arc::new(MasterKeys::single(MasterKey::from_bytes(1, &[5; 32])));
        let prov = Provisioner::new(mgmt.clone(), meta.db.clone(), master.clone());
        Self {
            admin,
            mgmt,
            meta,
            master,
            prov,
        }
    }

    async fn new_project(&self) -> ProjectId {
        let id = next_project_id();
        self.meta.register_id(id, ProjectStatus::Provisioning).await;
        id
    }

    async fn password(&self, id: ProjectId) -> SecretString {
        let sealed = self
            .meta
            .db
            .tenant_credentials(id)
            .await
            .unwrap()
            .unwrap()
            .secret
            .unwrap();
        envelope::open_login_password(&self.master, id, &sealed).unwrap()
    }

    fn login(&self, id: ProjectId, database: &str, password: &str) -> PgConnectOptions {
        PgConnectOptions::new_without_pgpass()
            .host(self.admin.get_host())
            .port(self.admin.get_port())
            .ssl_mode(PgSslMode::Disable)
            .username(&format!("p_{}_login", id.get()))
            .password(password)
            .database(database)
    }

    async fn admin_conn(&self, database: &str) -> PgConnection {
        PgConnection::connect_with(&self.admin.clone().database(database))
            .await
            .unwrap()
    }

    async fn remove(&self, id: ProjectId) {
        self.meta.set_status(id, ProjectStatus::Deleting).await;
        self.prov.deprovision(id).await.unwrap();
    }
}

fn code<T>(r: Result<T, sqlx::Error>) -> Option<String> {
    r.err().and_then(|e| {
        e.as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.into_owned())
    })
}

fn names(id: ProjectId) -> Vec<String> {
    [
        "anon", "login", "migrator", "owner", "service", "sql", "system", "user",
    ]
    .map(|s| format!("p_{}_{s}", id.get()))
    .to_vec()
}

type RoleAttrs = (String, bool, bool, i32, bool, bool);

async fn role_attrs(c: &mut PgConnection, id: ProjectId) -> Vec<RoleAttrs> {
    sqlx::query_as(
        "SELECT rolname::text, rolcanlogin, rolinherit, rolconnlimit, rolbypassrls, rolsuper
         FROM pg_roles WHERE rolname = ANY($1) ORDER BY rolname",
    )
    .bind(names(id))
    .fetch_all(c)
    .await
    .unwrap()
}

#[tokio::test]
async fn provision_follows_design_and_is_idempotent() {
    let env = Env::new(admin_or_skip!()).await;
    let (a, b) = (env.new_project().await, env.new_project().await);
    env.prov.provision(a).await.unwrap();
    env.prov.provision(a).await.unwrap(); // active: does nothing
    env.prov.provision(b).await.unwrap();
    assert_eq!(
        env.meta.db.project_status(a).await.unwrap(),
        Some(ProjectStatus::Active)
    );

    let mut c = env.admin_conn("postgres").await;
    let n = |s: &str| format!("p_{}_{s}", a.get());
    // (name, login, inherit, connection limit, bypassrls, superuser)
    assert_eq!(
        role_attrs(&mut c, a).await,
        vec![
            (n("anon"), false, true, -1, false, false),
            (n("login"), true, false, 10, false, false),
            (n("migrator"), false, false, 1, false, false),
            (n("owner"), false, true, -1, false, false),
            (n("service"), false, true, -1, true, false),
            (n("sql"), false, false, 2, false, false),
            (n("system"), false, true, -1, false, false),
            (n("user"), false, true, -1, false, false),
        ]
    );

    // memberships: login → anon/user/service; migrator → owner (INHERIT FALSE, SET TRUE)
    let members: Vec<(String, String, bool, bool)> = sqlx::query_as(
        "SELECT r.rolname::text, m.rolname::text, am.inherit_option, am.set_option
         FROM pg_auth_members am
         JOIN pg_roles r ON r.oid = am.roleid
         JOIN pg_roles m ON m.oid = am.member
         WHERE m.rolname = ANY($1) ORDER BY 2, 1",
    )
    .bind(names(a))
    .fetch_all(&mut c)
    .await
    .unwrap();
    let pairs: Vec<(&str, &str)> = members
        .iter()
        .map(|(r, m, _, _)| (r.as_str(), m.as_str()))
        .collect();
    let (anon, login, svc, user, owner, migrator) = (
        n("anon"),
        n("login"),
        n("service"),
        n("user"),
        n("owner"),
        n("migrator"),
    );
    assert_eq!(
        pairs,
        vec![
            (anon.as_str(), login.as_str()),
            (svc.as_str(), login.as_str()),
            (user.as_str(), login.as_str()),
            (owner.as_str(), migrator.as_str()),
        ]
    );
    assert_eq!((members[3].2, members[3].3), (false, true));

    // the password reached the server as a SCRAM verifier
    let rolpassword: String =
        sqlx::query_scalar("SELECT rolpassword FROM pg_authid WHERE rolname = $1")
            .bind(&login)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert!(rolpassword.starts_with("SCRAM-SHA-256$4096:"));

    let db = format!("p_{}", a.get());
    let public_connect: bool =
        sqlx::query_scalar("SELECT has_database_privilege('public', $1, 'CONNECT')")
            .bind(&db)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert!(!public_connect);
    c.close().await.unwrap();

    // schema owners
    let mut c = env.admin_conn(&db).await;
    let owners: Vec<(String, String)> = sqlx::query_as(
        "SELECT nspname::text, pg_get_userbyid(nspowner)::text FROM pg_namespace
         WHERE nspname IN ('auth', 'storage', 'qala', 'public') ORDER BY 1",
    )
    .fetch_all(&mut c)
    .await
    .unwrap();
    let system = n("system");
    assert_eq!(
        owners,
        vec![
            ("auth".into(), system.clone()),
            ("public".into(), owner.clone()),
            ("qala".into(), system.clone()),
            ("storage".into(), system.clone()),
        ]
    );
    c.close().await.unwrap();

    // end to end: the registry opens the pool with the secret from meta
    let reg = PoolRegistry::new(
        env.meta.db.clone(),
        env.master.clone(),
        Budget::new(4),
        RegistryConfig {
            host: env.admin.get_host().to_owned(),
            port: env.admin.get_port(),
            ssl_mode: PgSslMode::Disable,
            max_connections_per_pool: 2,
            max_pools: 100,
            idle_after: Duration::from_secs(300),
        },
    );
    let pool = reg.get(a).await.unwrap();
    let mut tx = pool.begin(&Ctx::anon(a)).await.unwrap();
    let r = sqlx::query("CREATE TABLE public.t (x int)")
        .execute(tx.conn())
        .await;
    assert_eq!(
        code(r).as_deref(),
        Some("42501"),
        "anon cannot create a table in public"
    );
    drop(tx);

    // without claims, auth.uid() returns NULL rather than an error (fail-closed)
    let key = Service::from_verified_key(a, ApiKeyId::from_uuid(Uuid::from_u128(9)));
    let mut anon_tx = pool.begin(&Ctx::anon(a)).await.unwrap();
    let mut svc_tx = pool.begin(&Ctx::service(a, key).unwrap()).await.unwrap();
    for tx in [&mut anon_tx, &mut svc_tx] {
        let uid: Option<Uuid> = sqlx::query_scalar("SELECT auth.uid()")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        assert_eq!(uid, None);
    }
    drop((anon_tx, svc_tx));

    let sub = UserId::from_uuid(Uuid::from_u128(77));
    let claims = VerifiedClaims::from_verified_jwt(
        a,
        sub,
        1,
        KeyId::parse("k1").unwrap(),
        UnixTime::from_secs(i64::MAX),
    );
    let mut tx = pool.begin(&Ctx::authed(a, claims).unwrap()).await.unwrap();
    let uid: Uuid = sqlx::query_scalar("SELECT auth.uid()")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(uid, Uuid::from_u128(77));
    drop(tx);
    drop(pool);
    reg.evict(a).await;

    // the login role cannot switch to owner / system
    let pw = env.password(a).await;
    let mut lc = PgConnection::connect_with(&env.login(a, &db, pw.expose_secret()))
        .await
        .unwrap();
    for target in [&owner, &system] {
        let r = sqlx::raw_sql(AssertSqlSafe(format!("SET ROLE \"{target}\"")))
            .execute(&mut lc)
            .await;
        assert_eq!(code(r).as_deref(), Some("42501"), "SET ROLE {target}");
    }
    lc.close().await.unwrap();

    // B's login role cannot connect to A's database
    let pw_b = env.password(b).await;
    let r = PgConnection::connect_with(&env.login(b, &db, pw_b.expose_secret())).await;
    assert_eq!(code(r).as_deref(), Some("42501"));

    // delete and delete again
    env.remove(a).await;
    env.prov.deprovision(a).await.unwrap();
    assert_eq!(
        env.meta.db.project_status(a).await.unwrap(),
        Some(ProjectStatus::Deleted)
    );
    let mut c = env.admin_conn("postgres").await;
    assert!(role_attrs(&mut c, a).await.is_empty());
    let db_left: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)")
            .bind(&db)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert!(!db_left);
    c.close().await.unwrap();
    let creds = env.meta.db.tenant_credentials(a).await.unwrap().unwrap();
    assert!(creds.secret.is_none());

    env.remove(b).await;
    env.meta.cleanup().await;
}

/// A previous run stopped halfway: the password was written to meta, roles have wrong attributes,
/// the database was created with PUBLIC CONNECT. Rerunning fixes all of it.
#[tokio::test]
async fn provision_converges_after_partial_run() {
    let env = Env::new(admin_or_skip!()).await;
    let id = env.new_project().await;
    let p = format!("p_{}", id.get());

    let known = SecretString::from("known-password-1");
    let sealed = envelope::seal_login_password(&env.master, id, &known).unwrap();
    assert!(
        env.meta
            .db
            .insert_login_secret_if_absent(id, &sealed)
            .await
            .unwrap()
    );
    let mut m = PgConnection::connect_with(&env.mgmt).await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!(
        "CREATE ROLE {p}_login LOGIN INHERIT CONNECTION LIMIT 99 PASSWORD 'wrong';
         CREATE ROLE {p}_anon LOGIN BYPASSRLS;"
    )))
    .execute(&mut m)
    .await
    .unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {p}")))
        .execute(&mut m)
        .await
        .unwrap();
    m.close().await.unwrap();

    env.prov.provision(id).await.unwrap();

    let mut c = env.admin_conn("postgres").await;
    let attrs = role_attrs(&mut c, id).await;
    assert_eq!(attrs.len(), 8);
    assert_eq!(
        attrs[0],
        (format!("{p}_anon"), false, true, -1, false, false)
    );
    assert_eq!(
        attrs[1],
        (format!("{p}_login"), true, false, 10, false, false)
    );
    let public_connect: bool =
        sqlx::query_scalar("SELECT has_database_privilege('public', $1, 'CONNECT')")
            .bind(&p)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert!(!public_connect);
    c.close().await.unwrap();

    // the first password in meta wins; the old password does not work
    let ok = PgConnection::connect_with(&env.login(id, &p, "known-password-1"))
        .await
        .unwrap();
    ok.close().await.unwrap();
    let r = PgConnection::connect_with(&env.login(id, &p, "wrong")).await;
    assert_eq!(code(r).as_deref(), Some("28P01"));

    env.remove(id).await;
    env.meta.cleanup().await;
}

#[tokio::test]
async fn deprovision_ends_open_sessions_and_states_are_enforced() {
    let env = Env::new(admin_or_skip!()).await;

    // meta generates the ID, the slug is validated
    let created = env.meta.db.create_project("demo-app").await.unwrap();
    assert_eq!(
        env.meta.db.project_status(created).await.unwrap(),
        Some(ProjectStatus::Provisioning)
    );
    assert!(env.meta.db.create_project("Demo App").await.is_err());

    let missing = next_project_id();
    assert!(matches!(
        env.prov.provision(missing).await,
        Err(TenantError::NotFound(_))
    ));

    let id = env.new_project().await;
    env.prov.provision(id).await.unwrap();
    assert!(matches!(
        env.prov.deprovision(id).await,
        Err(TenantError::WrongState {
            status: ProjectStatus::Active,
            ..
        })
    ));

    // deletion with an open session (the management role is not a superuser: pg_signal_backend)
    let db = format!("p_{}", id.get());
    let pw = env.password(id).await;
    let mut held = PgConnection::connect_with(&env.login(id, &db, pw.expose_secret()))
        .await
        .unwrap();
    env.remove(id).await;
    assert!(sqlx::query("SELECT 1").execute(&mut held).await.is_err());
    assert!(matches!(
        env.prov.provision(id).await,
        Err(TenantError::WrongState {
            status: ProjectStatus::Deleted,
            ..
        })
    ));

    env.meta.cleanup().await;
}

#[tokio::test]
async fn upgrade_restores_missing_objects_on_active_project() {
    let env = Env::new(admin_or_skip!()).await;
    let id = env.new_project().await;
    assert!(matches!(
        env.prov.upgrade(id).await,
        Err(TenantError::WrongState {
            status: ProjectStatus::Provisioning,
            ..
        })
    ));
    env.prov.provision(id).await.unwrap();

    // A project from an older version: a function added later is missing.
    let db = format!("p_{}", id.get());
    let mut c = env.admin_conn(&db).await;
    // Email lowercasing does not depend on the cluster's locale and matches the login counter's
    // (Rust) key.
    for s in ["İSTANBUL@X.COM", "Iğdır@x.az", "ΟΔΟΣ@x.gr", "STRAẞE@x.de"] {
        let pg: String = sqlx::query_scalar("SELECT lower($1)")
            .bind(s)
            .fetch_one(&mut c)
            .await
            .unwrap();
        assert_eq!(pg, s.to_lowercase(), "{s}");
    }
    let has_fn = "SELECT to_regprocedure('auth.bump_token_version(uuid)') IS NOT NULL";
    sqlx::raw_sql("DROP FUNCTION auth.bump_token_version(uuid)")
        .execute(&mut c)
        .await
        .unwrap();
    assert!(
        !sqlx::query_scalar::<_, bool>(has_fn)
            .fetch_one(&mut c)
            .await
            .unwrap()
    );

    env.prov.upgrade(id).await.unwrap();
    env.prov.upgrade(id).await.unwrap(); // idempotent
    assert!(
        sqlx::query_scalar::<_, bool>(has_fn)
            .fetch_one(&mut c)
            .await
            .unwrap()
    );
    c.close().await.unwrap();

    env.remove(id).await;
    env.meta.cleanup().await;
}

#[tokio::test]
async fn migration_timeout_ends_the_session() {
    let env = Env::new(admin_or_skip!()).await;
    let id = env.new_project().await;
    env.prov.provision(id).await.unwrap();
    let prov = Provisioner::new(env.mgmt.clone(), env.meta.db.clone(), env.master.clone())
        .with_migration_timeout(Duration::from_secs(1));

    // User SQL lifts the session's time limits; the limit on the CLI side still cuts it off.
    let r = prov
        .run_user_sql(
            id,
            "SET transaction_timeout = 0; SET lock_timeout = 0; CREATE TABLE partial (id int); SELECT pg_sleep(60);",
        )
        .await;
    assert!(matches!(r, Err(TenantError::MigrationTimeout)), "{r:?}");

    let mut c = env.admin_conn(&format!("p_{}", id.get())).await;
    let (sessions, can_login, table): (i64, bool, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM pg_stat_activity WHERE usename = $1),
                (SELECT rolcanlogin FROM pg_roles WHERE rolname = $1),
                to_regclass('public.partial') IS NOT NULL",
    )
    .bind(format!("p_{}_migrator", id.get()))
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!((sessions, can_login, table), (0, false, false));
    c.close().await.unwrap();

    env.remove(id).await;
    env.meta.cleanup().await;
}
