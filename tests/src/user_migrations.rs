//! Versioned user migrations: files apply once in order, an edited file is refused, a failing
//! file rolls back alone, branches keep the records, and the reconciler closes a migrator role
//! left open by a dead CLI.

use qala_tenant::{BranchOptions, MigrationFile, TenantError};
use qala_types::AdminRoles;

use crate::auth::Stack;
use crate::support::admin_or_skip;

fn file(name: &str, sql: &str) -> MigrationFile {
    MigrationFile::new(name, sql.into()).unwrap()
}

const NOTES: &str = "CREATE TABLE notes (id bigint PRIMARY KEY, body text NOT NULL);
     ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
     ALTER TABLE notes FORCE ROW LEVEL SECURITY;";

#[tokio::test]
async fn files_apply_once_in_order() {
    let st = Stack::new(admin_or_skip!(), 2).await;
    let (p, b) = (st.projects[0], st.projects[1]);
    let mut files = vec![
        file("0002_tags.sql", "ALTER TABLE notes ADD COLUMN tags text[];"),
        file("0001_notes.sql", NOTES),
    ];

    let r = st.prov.migrate_user(p, &files).await.unwrap();
    assert_eq!(
        (r.applied.clone(), r.unchanged),
        (vec!["0001".into(), "0002".into()], 0)
    );
    let r = st.prov.migrate_user(p, &files).await.unwrap();
    assert_eq!((r.applied.len(), r.unchanged), (0, 2));
    let list = st.prov.applied_migrations(p).await.unwrap();
    assert_eq!(
        list.iter()
            .map(|a| (a.version.as_str(), a.name.as_str()))
            .collect::<Vec<_>>(),
        [("0001", "notes"), ("0002", "tags")]
    );
    assert_eq!(list[0].checksum, files[1].checksum());

    // A failing file rolls back alone; the one before it stays applied.
    files.push(file(
        "0003_ok.sql",
        "CREATE INDEX notes_body ON notes (body);",
    ));
    files.push(file(
        "0004_bad.sql",
        "CREATE TABLE half (id int); SELECT no_such_fn();",
    ));
    let e = st.prov.migrate_user(p, &files).await.unwrap_err();
    assert!(
        matches!(&e, TenantError::UserMigrationFailed { file, .. } if file == "0004_bad.sql"),
        "{e}"
    );
    let mut db = st.db(p).await;
    let half: bool = sqlx::query_scalar("SELECT to_regclass('public.half') IS NOT NULL")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert!(!half);
    assert_eq!(st.prov.applied_migrations(p).await.unwrap().len(), 3);

    // An applied file that was edited stops the run before anything runs.
    files.pop();
    files[1] = file("0001_notes.sql", "SELECT 1;");
    files.push(file("0005_more.sql", "CREATE TABLE more (id int);"));
    let e = st.prov.migrate_user(p, &files).await.unwrap_err();
    assert!(e.to_string().contains("0001_notes.sql changed"), "{e}");
    let more: bool = sqlx::query_scalar("SELECT to_regclass('public.more') IS NOT NULL")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert!(!more);

    // The migrator is closed again; the history log has each file.
    let login: bool = sqlx::query_scalar("SELECT rolcanlogin FROM pg_roles WHERE rolname = $1")
        .bind(AdminRoles::for_project(p).migrator().as_str())
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert!(!login);
    let logged: i64 = sqlx::query_scalar("SELECT count(*) FROM qala.user_sql_log")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(logged, 3);

    // A branch has the same schema and the same records, so migrate continues there.
    let opts = BranchOptions {
        anonymize: false,
        seed: "x".into(),
    };
    st.prov.branch_into(p, b, &opts).await.unwrap();
    assert_eq!(
        st.prov.applied_migrations(b).await.unwrap(),
        st.prov.applied_migrations(p).await.unwrap()
    );
    files[1] = file("0001_notes.sql", NOTES);
    let r = st.prov.migrate_user(b, &files).await.unwrap();
    assert_eq!((r.applied, r.unchanged), (vec!["0005".to_owned()], 3));
    sqlx::Connection::close(db).await.unwrap();
    st.cleanup().await;
}

#[tokio::test]
async fn reconciler_closes_an_abandoned_migrator() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let role = AdminRoles::for_project(p).migrator().clone();
    let mut admin = st.db(p).await;
    // What a CLI that died after `open_migrator` leaves behind.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER ROLE {role} LOGIN PASSWORD 'left-open'"
    )))
    .execute(&mut admin)
    .await
    .unwrap();

    // While a migration holds the lock, nothing is touched.
    let lock = st.meta.db.migration_lock(p).await.unwrap();
    assert!(!st.prov.close_stale_migrators().await.unwrap().contains(&p));
    assert!(can_login(&mut admin, role.as_str()).await);
    sqlx::Connection::close(lock).await.unwrap();

    assert_eq!(st.prov.close_stale_migrators().await.unwrap(), vec![p]);
    assert!(!can_login(&mut admin, role.as_str()).await);
    assert!(st.prov.close_stale_migrators().await.unwrap().is_empty());
    sqlx::Connection::close(admin).await.unwrap();
    st.cleanup().await;
}

async fn can_login(c: &mut sqlx::PgConnection, role: &str) -> bool {
    sqlx::query_scalar("SELECT rolcanlogin FROM pg_roles WHERE rolname = $1")
        .bind(role)
        .fetch_one(c)
        .await
        .unwrap()
}
