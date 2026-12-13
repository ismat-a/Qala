//! Logical backup: a backup taken from a single snapshot restores exactly into a new project;
//! a tampered backup and a non-empty target are rejected.

use std::path::Path;

use sqlx::PgConnection;
use uuid::Uuid;

use crate::auth::Stack;
use crate::support::admin_or_skip;

const SCHEMA: &str = "CREATE TABLE notes (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        owner uuid REFERENCES auth.users (id),
        body text NOT NULL,
        tags text[],
        doc jsonb,
        raw bytea
     );
     ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
     INSERT INTO notes (body) VALUES ('from schema');
     CREATE TABLE note_log (n bigint);
     CREATE FUNCTION log_note() RETURNS trigger LANGUAGE plpgsql AS
       $$BEGIN INSERT INTO note_log VALUES (NEW.id); RETURN NEW; END$$;
     CREATE TRIGGER t_log AFTER INSERT ON notes FOR EACH ROW EXECUTE FUNCTION log_note();";

async fn seed(db: &mut PgConnection, root: &Path, project: i64) -> (Uuid, Uuid) {
    let user: Uuid = sqlx::query_scalar(
        "INSERT INTO auth.users (email, password_hash) VALUES ('a@example.com', 'h') RETURNING id",
    )
    .fetch_one(&mut *db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO notes (owner, body, tags, doc, raw) VALUES
           ($1, 'first', '{a,b}', '{\"k\": 1}', '\\x00ff'),
           (NULL, 'iki satır\nçok satırlı \"tırnak\"', NULL, NULL, NULL)",
    )
    .bind(user)
    .execute(&mut *db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO storage.buckets (id, public) VALUES ('docs', false)")
        .execute(&mut *db)
        .await
        .unwrap();
    let object: Uuid = sqlx::query_scalar(
        "INSERT INTO storage.objects (bucket, name, owner, size, content_type, sha256)
         VALUES ('docs', 'a.txt', $1, 5, 'text/plain', sha256('hello'::bytea)) RETURNING id",
    )
    .bind(user)
    .fetch_one(&mut *db)
    .await
    .unwrap();
    let dir = root.join(project.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(object.to_string()), b"hello").unwrap();
    sqlx::raw_sql(
        "INSERT INTO qala.forms (name, fields) VALUES ('contact', '[{\"name\":\"name\",\"type\":\"text\"}]');
         INSERT INTO qala.form_submissions (form, data, spam, reasons, digest)
         VALUES ('contact', '{\"name\":\"Alice\"}', false, '{}', 'd')",
    )
    .execute(&mut *db)
    .await
    .unwrap();
    (user, object)
}

type Note = (
    i64,
    Option<Uuid>,
    String,
    Option<Vec<String>>,
    Option<String>,
    Option<Vec<u8>>,
);

async fn notes(db: &mut PgConnection) -> Vec<Note> {
    sqlx::query_as("SELECT id, owner, body, tags, doc::text, raw FROM notes ORDER BY id")
        .fetch_all(db)
        .await
        .unwrap()
}

fn tmp(name: &str) -> std::path::PathBuf {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("qala-it-{name}-{}-{nanos}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[tokio::test]
async fn backup_restores_into_new_project() {
    let st = Stack::new(admin_or_skip!(), 2).await;
    let (src, dst) = (st.projects[0], st.projects[1]);
    let storage = tmp("storage");
    let out = tmp("backup");
    st.prov.run_user_sql(src, SCHEMA).await.unwrap();
    let (user, object) = seed(&mut st.db(src).await, &storage, src.get()).await;

    let b = st
        .prov
        .backup(
            src,
            &out,
            Some(&qala_storage::Blobs::Disk(storage.clone())),
            true,
        )
        .await
        .unwrap();
    assert!(b.missing_files.is_empty());
    assert_eq!(b.manifest.files, 1);
    let rows = |t: &str| {
        b.manifest
            .tables
            .iter()
            .find(|e| e.table == t)
            .unwrap()
            .rows
    };
    assert_eq!(rows("auth.users"), 1);
    // The INSERT in the schema adds nothing when replayed; the trigger does not fire on restore.
    assert_eq!(rows("public.\"notes\""), 3);
    assert_eq!(rows("public.\"note_log\""), 2);
    assert_eq!(rows("storage.objects"), 1);
    assert_eq!(rows("qala.form_submissions"), 1);
    assert!(b.manifest.tables.iter().all(|t| t.md5.is_some()));

    // No second backup into a non-empty directory.
    assert!(st.prov.backup(src, &out, None, false).await.is_err());

    let r = st
        .prov
        .restore(&out, dst, Some(&qala_storage::Blobs::Disk(storage.clone())))
        .await
        .unwrap();
    assert_eq!(r.files, 1);
    let (mut s, mut d) = (st.db(src).await, st.db(dst).await);
    assert_eq!(notes(&mut s).await, notes(&mut d).await);
    let log = "SELECT array_agg(n ORDER BY n) FROM note_log";
    let src_log: Vec<i64> = sqlx::query_scalar(log).fetch_one(&mut s).await.unwrap();
    let dst_log: Vec<i64> = sqlx::query_scalar(log).fetch_one(&mut d).await.unwrap();
    assert_eq!(src_log, dst_log);
    let u: (Uuid, String) = sqlx::query_as("SELECT id, password_hash FROM auth.users")
        .fetch_one(&mut d)
        .await
        .unwrap();
    assert_eq!(u, (user, "h".into()));
    let o: (Uuid, String, Uuid) = sqlx::query_as("SELECT id, name, owner FROM storage.objects")
        .fetch_one(&mut d)
        .await
        .unwrap();
    assert_eq!(o, (object, "a.txt".into(), user));
    let file = storage.join(dst.get().to_string()).join(object.to_string());
    assert_eq!(std::fs::read(file).unwrap(), b"hello");
    let sub: String = sqlx::query_scalar("SELECT data->>'name' FROM qala.form_submissions")
        .fetch_one(&mut d)
        .await
        .unwrap();
    assert_eq!(sub, "Alice");
    // The sequence continues, RLS came with the schema.
    let next: i64 = sqlx::query_scalar("INSERT INTO notes (body) VALUES ('x') RETURNING id")
        .fetch_one(&mut d)
        .await
        .unwrap();
    assert_eq!(next, 4);
    let logged: i64 = sqlx::query_scalar("SELECT count(*) FROM note_log")
        .fetch_one(&mut d)
        .await
        .unwrap();
    assert_eq!(logged, 3, "trigger is enabled again after the restore");
    let rls: bool =
        sqlx::query_scalar("SELECT relrowsecurity FROM pg_class WHERE oid = 'notes'::regclass")
            .fetch_one(&mut d)
            .await
            .unwrap();
    assert!(rls);

    // The target is no longer empty: a second restore is rejected.
    assert!(
        st.prov
            .restore(&out, dst, Some(&qala_storage::Blobs::Disk(storage.clone())))
            .await
            .is_err()
    );
    drop((s, d));

    let _ = std::fs::remove_dir_all(&out);
    let _ = std::fs::remove_dir_all(&storage);
    st.cleanup().await;
}

#[tokio::test]
async fn tampered_backup_is_rejected_without_partial_data() {
    let st = Stack::new(admin_or_skip!(), 2).await;
    let (src, dst) = (st.projects[0], st.projects[1]);
    let storage = tmp("storage");
    let out = tmp("backup");
    st.prov.run_user_sql(src, SCHEMA).await.unwrap();
    seed(&mut st.db(src).await, &storage, src.get()).await;
    let b = st
        .prov
        .backup(
            src,
            &out,
            Some(&qala_storage::Blobs::Disk(storage.clone())),
            true,
        )
        .await
        .unwrap();

    // A file name in the manifest that escapes the directory is rejected.
    let manifest = out.join("manifest.json");
    let good = std::fs::read_to_string(&manifest).unwrap();
    let first = &b.manifest.tables[0].file;
    std::fs::write(
        &manifest,
        good.replacen(first.as_str(), "../../etc/passwd", 1),
    )
    .unwrap();
    let e = st
        .prov
        .restore(&out, dst, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("invalid file name"), "{e}");
    std::fs::write(&manifest, &good).unwrap();

    // If one letter changes in a data file (even with an intact format) the checksum fails; the
    // operation is rolled back.
    let notes = b
        .manifest
        .tables
        .iter()
        .find(|t| t.table == "public.\"notes\"")
        .unwrap();
    let path = out.join(&notes.file);
    let mut bytes = std::fs::read(&path).unwrap();
    let i = bytes.windows(5).position(|w| w == b"first").unwrap();
    bytes[i + 2] = b'm';
    std::fs::write(&path, bytes).unwrap();
    let e = st
        .prov
        .restore(&out, dst, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("digest mismatch"), "{e}");
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.users")
        .fetch_one(&mut st.db(dst).await)
        .await
        .unwrap();
    assert_eq!(users, 0);

    let _ = std::fs::remove_dir_all(&out);
    let _ = std::fs::remove_dir_all(&storage);
    st.cleanup().await;
}

#[tokio::test]
async fn encrypted_archives_rotate_and_restore() {
    let st = Stack::new(admin_or_skip!(), 2).await;
    let (src, dst) = (st.projects[0], st.projects[1]);
    let storage = tmp("archive-storage");
    let target_dir = tmp("archive-target");
    let blobs = qala_storage::Blobs::Disk(storage.clone());
    let target = qala_storage::Blobs::Disk(target_dir.clone());
    st.prov.run_user_sql(src, SCHEMA).await.unwrap();
    seed(&mut st.db(src).await, &storage, src.get()).await;

    let id = qala_archive::Identity::generate();
    let recipients = [id.recipient()];
    let mut keys = Vec::new();
    for _ in 0..3 {
        let a = st
            .prov
            .backup_archive(src, Some(&blobs), &target, &recipients, true)
            .await
            .unwrap();
        assert!(a.encrypted && a.key.ends_with(".tar.gz.age"), "{}", a.key);
        assert!(a.key.starts_with(&format!("backups/{src}/")));
        keys.push(a.key);
    }
    // Encrypted at rest: no table data or file content in the clear.
    let raw = std::fs::read(target_dir.join(&keys[2])).unwrap();
    assert!(raw.starts_with(b"age-encryption.org/v1\n"));
    assert!(!raw.windows(5).any(|w| w == b"hello"));
    // The temporary backup directory and archive were cleaned up.
    let spool: Vec<_> = std::fs::read_dir(target_dir.join(".tmp"))
        .unwrap()
        .collect();
    assert!(spool.is_empty(), "{spool:?}");

    // Retention keeps the newest.
    let listed = qala_tenant::archive::list(&target, src).await.unwrap();
    assert_eq!(listed.len(), 3);
    let deleted = qala_tenant::archive::prune(&target, src, 2).await.unwrap();
    assert_eq!(deleted, vec![listed[0].key.clone()]);
    let left: Vec<String> = qala_tenant::archive::list(&target, src)
        .await
        .unwrap()
        .into_iter()
        .map(|l| l.key)
        .collect();
    assert_eq!(left, vec![listed[1].key.clone(), listed[2].key.clone()]);
    // `keep 0` still keeps one.
    assert_eq!(
        qala_tenant::archive::prune(&target, src, 0)
            .await
            .unwrap()
            .len(),
        1
    );

    // Without the identity the archive does not open; with it, it restores exactly.
    let latest = &left[1];
    let other = qala_archive::Identity::generate();
    let dir = tmp("archive-unpacked");
    assert!(
        qala_tenant::archive::fetch(&target, latest, &[other], &dir)
            .await
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&dir);
    qala_tenant::archive::fetch(&target, latest, &[id], &dir)
        .await
        .unwrap();
    let r = st.prov.restore(&dir, dst, Some(&blobs)).await.unwrap();
    assert_eq!(r.files, 1);
    assert!(r.manifest.tables.iter().all(|t| t.md5.is_some()));
    assert_eq!(
        notes(&mut st.db(src).await).await,
        notes(&mut st.db(dst).await).await
    );
    let file = storage.join(dst.get().to_string());
    assert_eq!(std::fs::read_dir(file).unwrap().count(), 1);

    for d in [&dir, &storage, &target_dir] {
        let _ = std::fs::remove_dir_all(d);
    }
    st.cleanup().await;
}
