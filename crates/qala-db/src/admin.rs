//! Yönetim paneli için salt okunur proje görünümleri (tenant 0010). Yalnızca `service` rolü.

use serde_json::{Value, json};

use crate::ctx::{Ctx, Service};
use crate::error::DbError;
use crate::pool::TenantPool;

/// `public` tabloları ve kullanıcı sayısı.
pub async fn overview(pool: &TenantPool, ctx: &Ctx<Service>) -> Result<Value, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let users: i64 = sqlx::query_scalar("SELECT qala.admin_user_count()")
        .fetch_one(tx.conn())
        .await?;
    let tables: Vec<(String, i64, i64, bool, bool)> = sqlx::query_as(
        "SELECT name, rows_estimate, size_bytes, rls, forced FROM qala.admin_tables()",
    )
    .fetch_all(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(json!({
        "users": users,
        "tables": tables
            .into_iter()
            .map(|(name, rows, size, rls, forced)| json!({
                "name": name,
                "rows_estimate": rows,
                "size_bytes": size,
                "rls": rls,
                "forced_rls": forced,
                // Data API yalnızca RLS + FORCE RLS tabloları açar.
                "api_exposed": rls && forced,
            }))
            .collect::<Vec<_>>(),
    }))
}

/// Kullanıcılar, en yeni önce; `search` e-postada geçen metin.
pub async fn users(
    pool: &TenantPool,
    ctx: &Ctx<Service>,
    search: Option<&str>,
    limit: i32,
    offset: i32,
) -> Result<Value, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let rows: Vec<(uuid::Uuid, String, String, i64)> = sqlx::query_as(
        "SELECT id, email,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), total
         FROM qala.admin_users($1, $2, $3)",
    )
    .bind(search)
    .bind(limit)
    .bind(offset)
    .fetch_all(tx.conn())
    .await?;
    let total = match rows.first() {
        Some(r) => r.3,
        None => {
            sqlx::query_scalar(
                "SELECT CASE WHEN $1::text IS NULL THEN qala.admin_user_count() ELSE 0 END",
            )
            .bind(search)
            .fetch_one(tx.conn())
            .await?
        }
    };
    tx.commit().await?;
    Ok(json!({
        "total": total,
        "users": rows
            .into_iter()
            .map(|(id, email, created_at, _)| json!({"id": id, "email": email, "created_at": created_at}))
            .collect::<Vec<_>>(),
    }))
}
