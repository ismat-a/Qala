//! Sunucu sürümü.

use sqlx::{Connection, PgConnection};

async fn connect() -> Option<PgConnection> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL yok, test atlandı");
        return None;
    };
    Some(
        PgConnection::connect(&url)
            .await
            .expect("PostgreSQL'e bağlanılamadı"),
    )
}

#[tokio::test]
async fn server_is_pg19_or_newer() {
    let Some(mut conn) = connect().await else {
        return;
    };
    let v: String = sqlx::query_scalar("SHOW server_version_num")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let v: u32 = v.parse().unwrap();
    assert!(v >= 190000, "PostgreSQL 19 gerekli, bulunan {v}");
}
