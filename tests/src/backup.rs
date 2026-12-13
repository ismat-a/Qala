//! Mantıksal yedek: tek anlık görüntüden alınan yedek yeni bir projeye birebir geri yüklenir;
//! bozulmuş yedek ve dolu hedef reddedilir.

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
     INSERT INTO notes (body) VALUES ('şemadan');
     CREATE TABLE note_log (n bigint);
     CREATE FUNCTION log_note() RETURNS trigger LANGUAGE plpgsql AS
       $$BEGIN INSERT INTO note_log VALUES (NEW.id); RETURN NEW; END$$;
     CREATE TRIGGER t_log AFTER INSERT ON notes FOR EACH ROW EXECUTE FUNCTION log_note();";

async fn seed(db: &mut PgConnection, root: &Path, project: i64) -> (Uuid, Uuid) {
    let user: Uuid = sqlx::query_scalar(
        "INSERT INTO auth.users (email, password_hash) VALUES ('ali@ornek.com', 'h') RETURNING id",
    )
    .fetch_one(&mut *db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO notes (owner, body, tags, doc, raw) VALUES
           ($1, 'ilk', '{a,b}', '{\"k\": 1}', '\\x00ff'),
           (NULL, 'iki satır\nçok satırlı \"tırnak\"', NULL, NULL, NULL)",
    )
    .bind(user)
    .execute(&mut *db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO storage.buckets (id, public) VALUES ('belge', false)")
        .execute(&mut *db)
        .await
        .unwrap();
    let object: Uuid = sqlx::query_scalar(
        "INSERT INTO storage.objects (bucket, name, owner, size, content_type, sha256)
         VALUES ('belge', 'a.txt', $1, 5, 'text/plain', sha256('merha'::bytea)) RETURNING id",
    )
    .bind(user)
    .fetch_one(&mut *db)
    .await
    .unwrap();
    let dir = root.join(project.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(object.to_string()), b"merha").unwrap();
    sqlx::raw_sql(
        "INSERT INTO qala.forms (name, fields) VALUES ('iletisim', '[{\"name\":\"ad\",\"type\":\"text\"}]');
         INSERT INTO qala.form_submissions (form, data, spam, reasons, digest)
         VALUES ('iletisim', '{\"ad\":\"Ali\"}', false, '{}', 'd')",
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
        .backup(src, &out, Some(&storage), true)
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
    // Şemadaki INSERT yeniden oynatılınca bir daha eklenmez; tetikleyici yüklemede çalışmaz.
    assert_eq!(rows("public.\"notes\""), 3);
    assert_eq!(rows("public.\"note_log\""), 2);
    assert_eq!(rows("storage.objects"), 1);
    assert_eq!(rows("qala.form_submissions"), 1);
    assert!(b.manifest.tables.iter().all(|t| t.md5.is_some()));

    // Dolu dizine ikinci yedek alınmaz.
    assert!(st.prov.backup(src, &out, None, false).await.is_err());

    let r = st.prov.restore(&out, dst, Some(&storage)).await.unwrap();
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
    assert_eq!(std::fs::read(file).unwrap(), b"merha");
    let sub: String = sqlx::query_scalar("SELECT data->>'ad' FROM qala.form_submissions")
        .fetch_one(&mut d)
        .await
        .unwrap();
    assert_eq!(sub, "Ali");
    // Sayaç devam eder, RLS şemayla geldi.
    let next: i64 = sqlx::query_scalar("INSERT INTO notes (body) VALUES ('x') RETURNING id")
        .fetch_one(&mut d)
        .await
        .unwrap();
    assert_eq!(next, 4);
    let logged: i64 = sqlx::query_scalar("SELECT count(*) FROM note_log")
        .fetch_one(&mut d)
        .await
        .unwrap();
    assert_eq!(logged, 3, "tetikleyici yüklemeden sonra yeniden açık");
    let rls: bool =
        sqlx::query_scalar("SELECT relrowsecurity FROM pg_class WHERE oid = 'notes'::regclass")
            .fetch_one(&mut d)
            .await
            .unwrap();
    assert!(rls);

    // Hedef artık dolu: ikinci geri yükleme reddedilir.
    assert!(st.prov.restore(&out, dst, Some(&storage)).await.is_err());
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
        .backup(src, &out, Some(&storage), true)
        .await
        .unwrap();

    // Manifestte dizin dışına çıkan dosya adı reddedilir.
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
    assert!(e.contains("geçersiz dosya adı"), "{e}");
    std::fs::write(&manifest, &good).unwrap();

    // Veri dosyasında tek harf değişirse (biçim sağlam kalsa bile) özet tutmaz; işlem geri
    // alınır.
    let notes = b
        .manifest
        .tables
        .iter()
        .find(|t| t.table == "public.\"notes\"")
        .unwrap();
    let path = out.join(&notes.file);
    let mut bytes = std::fs::read(&path).unwrap();
    let i = bytes.windows(3).position(|w| w == b"ilk").unwrap();
    bytes[i + 2] = b'm';
    std::fs::write(&path, bytes).unwrap();
    let e = st
        .prov
        .restore(&out, dst, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("özet uyuşmuyor"), "{e}");
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.users")
        .fetch_one(&mut st.db(dst).await)
        .await
        .unwrap();
    assert_eq!(users, 0);

    let _ = std::fs::remove_dir_all(&out);
    let _ = std::fs::remove_dir_all(&storage);
    st.cleanup().await;
}
