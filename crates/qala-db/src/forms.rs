//! Herkese açık formlar (tenant `qala.forms`, `qala.form_submit`). Ziyaretçi tarafı `anon`
//! bağlamında yalnızca SECURITY DEFINER fonksiyonlarını çağırır; yönetim gizli anahtarla
//! (`service`).

use serde_json::Value;
use uuid::Uuid;

use crate::ctx::{Anon, Ctx, Service};
use crate::error::DbError;
use crate::pool::TenantPool;

/// Açık formun tanımı (`fields`, `honeypot`, `pow_max`); yoksa ya da kapalıysa `None`.
pub async fn public_spec(
    pool: &TenantPool,
    ctx: &Ctx<Anon>,
    form: &str,
) -> Result<Option<Value>, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let v: Option<Value> = sqlx::query_scalar("SELECT qala.form_get($1)")
        .bind(form)
        .fetch_one(tx.conn())
        .await?;
    tx.commit().await?;
    Ok(v)
}

/// Görevi kaydeder; form yoksa `None`.
pub async fn challenge(
    pool: &TenantPool,
    ctx: &Ctx<Anon>,
    form: &str,
    salt: &str,
    challenge: &str,
) -> Result<Option<Uuid>, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let v: Option<Uuid> = sqlx::query_scalar("SELECT qala.form_challenge($1, $2, $3)")
        .bind(form)
        .bind(salt)
        .bind(challenge)
        .fetch_one(tx.conn())
        .await?;
    tx.commit().await?;
    Ok(v)
}

/// Gönderim sonucu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submitted {
    Ok {
        id: Uuid,
        spam: bool,
    },
    /// Görev yok, harcanmış ya da süresi dolmuş.
    BadToken,
    /// Çözüm yanlış (görev harcandı).
    BadPow,
}

pub async fn submit(
    pool: &TenantPool,
    ctx: &Ctx<Anon>,
    form: &str,
    nonce: Uuid,
    number: i64,
    data: &Value,
    reasons: &[&str],
) -> Result<Submitted, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let v: Value = sqlx::query_scalar("SELECT qala.form_submit($1, $2, $3, $4, $5)")
        .bind(form)
        .bind(nonce)
        .bind(number)
        .bind(data)
        .bind(reasons)
        .fetch_one(tx.conn())
        .await?;
    tx.commit().await?;
    Ok(match v["status"].as_str() {
        Some("ok") => Submitted::Ok {
            id: v["id"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .ok_or(DbError::Inconsistent("form_submit kimlik döndürmedi"))?,
            spam: v["spam"].as_bool().unwrap_or(false),
        },
        Some("bad_pow") => Submitted::BadPow,
        _ => Submitted::BadToken,
    })
}

/// Tanımı yazar (varsa değiştirir).
pub async fn define(
    pool: &TenantPool,
    ctx: &Ctx<Service>,
    form: &str,
    fields: &Value,
    honeypot: Option<&str>,
    pow_max: i32,
    enabled: bool,
) -> Result<(), DbError> {
    let mut tx = pool.begin(ctx).await?;
    sqlx::query(
        "INSERT INTO qala.forms (name, fields, honeypot, pow_max, enabled)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (name) DO UPDATE SET fields = EXCLUDED.fields,
             honeypot = EXCLUDED.honeypot, pow_max = EXCLUDED.pow_max,
             enabled = EXCLUDED.enabled",
    )
    .bind(form)
    .bind(fields)
    .bind(honeypot)
    .bind(pow_max)
    .bind(enabled)
    .execute(tx.conn())
    .await?;
    tx.commit().await
}

/// Tanımlar.
pub async fn list(pool: &TenantPool, ctx: &Ctx<Service>) -> Result<Value, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let v: Value = sqlx::query_scalar(
        "SELECT coalesce(jsonb_agg(jsonb_build_object(
                    'name', name, 'fields', fields, 'honeypot', honeypot, 'pow_max', pow_max,
                    'enabled', enabled, 'created_at', created_at) ORDER BY name), '[]')
         FROM qala.forms",
    )
    .fetch_one(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(v)
}

/// Formu ve bütün gönderimlerini siler; yoksa `false`.
pub async fn drop(pool: &TenantPool, ctx: &Ctx<Service>, form: &str) -> Result<bool, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let n = sqlx::query("DELETE FROM qala.forms WHERE name = $1")
        .bind(form)
        .execute(tx.conn())
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(n > 0)
}

/// Gelen kutusu (`spam = false`) ya da spam kutusu, yeniden eskiye.
pub async fn submissions(
    pool: &TenantPool,
    ctx: &Ctx<Service>,
    form: &str,
    spam: bool,
    limit: i64,
    before: Option<Uuid>,
) -> Result<Value, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let v: Value = sqlx::query_scalar(
        "SELECT coalesce(jsonb_agg(jsonb_build_object(
                    'id', s.id, 'data', s.data, 'spam', s.spam, 'reasons', s.reasons,
                    'created_at', s.created_at) ORDER BY s.created_at DESC, s.id DESC), '[]')
         FROM (SELECT * FROM qala.form_submissions
               WHERE form = $1 AND spam = $2
                 AND ($4::uuid IS NULL OR (created_at, id) <
                      (SELECT created_at, id FROM qala.form_submissions WHERE id = $4))
               ORDER BY created_at DESC, id DESC LIMIT $3) s",
    )
    .bind(form)
    .bind(spam)
    .bind(limit)
    .bind(before)
    .fetch_one(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(v)
}

/// Gönderimi gelen kutusu ile spam kutusu arasında taşır; yoksa `false`.
pub async fn mark(
    pool: &TenantPool,
    ctx: &Ctx<Service>,
    form: &str,
    id: Uuid,
    spam: bool,
) -> Result<bool, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let n = sqlx::query("UPDATE qala.form_submissions SET spam = $3 WHERE form = $1 AND id = $2")
        .bind(form)
        .bind(id)
        .bind(spam)
        .execute(tx.conn())
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(n > 0)
}

/// Gönderimi siler; yoksa `false`.
pub async fn delete(
    pool: &TenantPool,
    ctx: &Ctx<Service>,
    form: &str,
    id: Uuid,
) -> Result<bool, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let n = sqlx::query("DELETE FROM qala.form_submissions WHERE form = $1 AND id = $2")
        .bind(form)
        .bind(id)
        .execute(tx.conn())
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(n > 0)
}
