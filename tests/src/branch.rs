//! Project branch: the schema is rebuilt from history and data is copied; `--anonymize` masks
//! personal data deterministically with a seed.

use qala_tenant::BranchOptions;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::auth::Stack;
use crate::support::admin_or_skip;

const SCHEMA: &str = "CREATE TABLE customers (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        user_id uuid REFERENCES auth.users (id),
        email text NOT NULL,
        ad_soyad text,
        telefon varchar(20),
        ip inet,
        city text,
        notes text,
        score int
     );
     COMMENT ON COLUMN customers.notes IS 'qala:mask=text';
     COMMENT ON COLUMN customers.city IS 'qala:mask=keep';
     CREATE TABLE orders (
        id serial PRIMARY KEY,
        customer bigint NOT NULL REFERENCES customers (id),
        total numeric(10,2) NOT NULL
     );
     ALTER TABLE customers ENABLE ROW LEVEL SECURITY;";

async fn seed(db: &mut PgConnection) -> Uuid {
    let user: Uuid = sqlx::query_scalar(
        "INSERT INTO auth.users (email, password_hash) VALUES ('a@example.com', 'h') RETURNING id",
    )
    .fetch_one(&mut *db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO customers (user_id, email, ad_soyad, telefon, ip, city, notes, score) VALUES
           ($1, 'alice@example.com', 'Alice Lee', '+905551112233', '10.0.0.1', 'Baku', 'secret', 7),
           (NULL, 'bob@example.com', NULL, NULL, NULL, 'Izmir', NULL, 3)",
    )
    .bind(user)
    .execute(&mut *db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO orders (customer, total) VALUES (1, 10.5), (1, 20), (2, 5)")
        .execute(&mut *db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO storage.buckets (id, public) VALUES ('docs', true)")
        .execute(&mut *db)
        .await
        .unwrap();
    user
}

type Row = (
    i64,
    Option<Uuid>,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i32>,
);

async fn customers(db: &mut PgConnection) -> Vec<Row> {
    sqlx::query_as(
        "SELECT id, user_id, email, ad_soyad, telefon, ip::text, city, notes, score
         FROM customers ORDER BY id",
    )
    .fetch_all(db)
    .await
    .unwrap()
}

#[tokio::test]
async fn branch_copies_schema_and_data() {
    let st = Stack::new(admin_or_skip!(), 2).await;
    let (src, dst) = (st.projects[0], st.projects[1]);
    st.prov.run_user_sql(src, SCHEMA).await.unwrap();
    let user = seed(&mut st.db(src).await).await;

    let opts = BranchOptions {
        anonymize: false,
        seed: "x".into(),
    };
    let copied = st.prov.branch_into(src, dst, &opts).await.unwrap();
    let rows = |t: &str| copied.iter().find(|c| c.table == t).unwrap().rows;
    assert_eq!(rows("auth.users"), 1);
    assert_eq!(rows("public.customers"), 2);
    assert_eq!(rows("public.orders"), 3);
    assert!(copied.iter().all(|c| c.masked.is_empty()));

    let (mut s, mut d) = (st.db(src).await, st.db(dst).await);
    assert_eq!(customers(&mut s).await, customers(&mut d).await);
    let u: (Uuid, String, String) =
        sqlx::query_as("SELECT id, email, password_hash FROM auth.users")
            .fetch_one(&mut d)
            .await
            .unwrap();
    assert_eq!(u, (user, "a@example.com".into(), "h".into()));
    // Sequences continue; RLS and comments were rebuilt from history.
    let next: i64 =
        sqlx::query_scalar("INSERT INTO customers (email) VALUES ('new@example.com') RETURNING id")
            .fetch_one(&mut d)
            .await
            .unwrap();
    assert_eq!(next, 3);
    let next: i32 =
        sqlx::query_scalar("INSERT INTO orders (customer, total) VALUES (1, 1) RETURNING id")
            .fetch_one(&mut d)
            .await
            .unwrap();
    assert_eq!(next, 4);
    let rls: bool =
        sqlx::query_scalar("SELECT relrowsecurity FROM pg_class WHERE oid = 'customers'::regclass")
            .fetch_one(&mut d)
            .await
            .unwrap();
    assert!(rls);
    let bucket: bool = sqlx::query_scalar("SELECT public FROM storage.buckets WHERE id = 'docs'")
        .fetch_one(&mut d)
        .await
        .unwrap();
    assert!(bucket);
    // Events fired during the copy are not left in the target.
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM qala.events")
        .fetch_one(&mut d)
        .await
        .unwrap();
    assert_eq!(events, 0);

    // The target is no longer empty: a second branch is rejected.
    assert!(st.prov.branch_into(src, dst, &opts).await.is_err());
}

#[tokio::test]
async fn branch_copies_storage_objects_and_files() {
    let st = Stack::new(admin_or_skip!(), 2).await;
    let (src, dst) = (st.projects[0], st.projects[1]);
    st.prov.run_user_sql(src, SCHEMA).await.unwrap();
    let user = seed(&mut st.db(src).await).await;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO storage.objects (bucket, name, owner, size, content_type, sha256)
         VALUES ('docs', 'a.txt', $1, 5, 'text/plain', sha256('hello'::bytea)),
                ('docs', 'gone.txt', $1, 1, 'text/plain', sha256('x'::bytea))
         RETURNING id",
    )
    .bind(user)
    .fetch_all(&mut st.db(src).await)
    .await
    .unwrap();
    let root = std::env::temp_dir().join(format!("qala-branch-{}", Uuid::now_v7()));
    let blobs = qala_storage::Blobs::Disk(root.clone());
    // Only the first object has a file.
    blobs
        .put_bytes(&qala_storage::object_key(src.get(), ids[0]), "hello".into())
        .await
        .unwrap();

    let opts = BranchOptions {
        anonymize: false,
        seed: "x".into(),
    };
    st.prov.branch_into(src, dst, &opts).await.unwrap();
    let o = st.prov.branch_objects(src, dst, &blobs).await.unwrap();
    assert_eq!(o.rows, 1);
    assert_eq!(o.missing, vec![ids[1]]);
    let mut d = st.db(dst).await;
    let rows: Vec<(Uuid, String, Option<Uuid>)> =
        sqlx::query_as("SELECT id, name, owner FROM storage.objects")
            .fetch_all(&mut d)
            .await
            .unwrap();
    assert_eq!(rows, vec![(ids[0], "a.txt".into(), Some(user))]);
    let file = root.join(dst.get().to_string()).join(ids[0].to_string());
    assert_eq!(std::fs::read(file).unwrap(), b"hello");
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM qala.events")
        .fetch_one(&mut d)
        .await
        .unwrap();
    assert_eq!(events, 0, "copied objects are not announced as new uploads");
    // The source is untouched.
    assert!(
        root.join(src.get().to_string())
            .join(ids[0].to_string())
            .exists()
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn anonymized_branch_masks_personal_data_deterministically() {
    let st = Stack::new(admin_or_skip!(), 4).await;
    let [src, a, b, c] = st.projects[..] else {
        unreachable!()
    };
    st.prov.run_user_sql(src, SCHEMA).await.unwrap();
    let user = seed(&mut st.db(src).await).await;
    let opts = BranchOptions {
        anonymize: true,
        seed: "seed".into(),
    };
    let copied = st.prov.branch_into(src, a, &opts).await.unwrap();
    st.prov.branch_into(src, b, &opts).await.unwrap();
    let masked = &copied
        .iter()
        .find(|c| c.table == "public.customers")
        .unwrap()
        .masked;
    assert_eq!(masked, &["email", "ad_soyad", "telefon", "ip", "notes"]);

    let (mut s, mut da, mut db) = (st.db(src).await, st.db(a).await, st.db(b).await);
    let orig = customers(&mut s).await;
    let got = customers(&mut da).await;
    assert_eq!(got, customers(&mut db).await, "same seed, same result");
    assert_eq!(got.len(), 2);
    let (r, o) = (&got[0], &orig[0]);
    assert_eq!(
        (r.0, r.1, r.6.as_deref(), r.8),
        (o.0, Some(user), Some("Baku"), Some(7))
    );
    assert!(
        r.2.starts_with('u') && r.2.ends_with("@example.invalid"),
        "{}",
        r.2
    );
    assert!(r.3.as_deref().unwrap().starts_with("Person "));
    let tel = r.4.as_deref().unwrap();
    assert!(tel.starts_with("+90") && tel.len() == 13, "{tel}");
    assert_eq!(r.5, None, "ip is removed");
    assert_eq!(r.7.as_deref().unwrap().len(), 16);
    // NULL stays NULL; the real values appear nowhere in the target.
    assert_eq!(
        (got[1].3.clone(), got[1].4.clone(), got[1].7.clone()),
        (None, None, None)
    );
    let leaked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM customers c
         WHERE c::text ~ '(alice|bob|Alice|5551112233|secret|10\\.0\\.0\\.1)'",
    )
    .fetch_one(&mut da)
    .await
    .unwrap();
    assert_eq!(leaked, 0);
    let (email, hash): (String, String) =
        sqlx::query_as("SELECT email, password_hash FROM auth.users WHERE id = $1")
            .bind(user)
            .fetch_one(&mut da)
            .await
            .unwrap();
    assert!(email.ends_with("@example.invalid"));
    assert_eq!(hash, "!");
    let orders: i64 = sqlx::query_scalar("SELECT count(*) FROM orders")
        .fetch_one(&mut da)
        .await
        .unwrap();
    assert_eq!(orders, 3);

    // A different seed gives a different result.
    let other = BranchOptions {
        anonymize: true,
        seed: "other".into(),
    };
    st.prov.branch_into(src, c, &other).await.unwrap();
    let got_c = customers(&mut st.db(c).await).await;
    assert_ne!(got_c[0].2, got[0].2);
}
