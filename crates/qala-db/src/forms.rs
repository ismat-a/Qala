//! Public forms (tenant `qala.forms`, `qala.form_submit`). The visitor side only calls
//! SECURITY DEFINER functions in the `anon` context; management uses the secret key
//! (`service`).

use serde_json::Value;
use uuid::Uuid;

use crate::ctx::{Anon, Ctx, Service};
use crate::error::DbError;
use crate::pool::TenantPool;

/// Definition of an open form (`fields`, `honeypot`, `pow_max`); `None` if missing or closed.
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

/// Stores the challenge; `None` if the form does not exist.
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

/// Submission result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submitted {
    Ok {
        id: Uuid,
        spam: bool,
    },
    /// The challenge is missing, spent or expired.
    BadToken,
    /// Wrong solution (the challenge is spent).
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
                .ok_or(DbError::Inconsistent("form_submit returned no id"))?,
            spam: v["spam"].as_bool().unwrap_or(false),
        },
        Some("bad_pow") => Submitted::BadPow,
        _ => Submitted::BadToken,
    })
}

#[derive(Debug)]
pub struct Definition<'a> {
    pub fields: &'a Value,
    pub honeypot: Option<&'a str>,
    pub pow_max: i32,
    pub enabled: bool,
}

/// Returns false when another writer already claimed the name in create-only mode.
pub async fn define(
    pool: &TenantPool,
    ctx: &Ctx<Service>,
    form: &str,
    spec: Definition<'_>,
    create_only: bool,
) -> Result<bool, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let result = sqlx::query(
        "INSERT INTO qala.forms (name, fields, honeypot, pow_max, enabled)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (name) DO UPDATE SET fields = EXCLUDED.fields,
             honeypot = EXCLUDED.honeypot, pow_max = EXCLUDED.pow_max,
             enabled = EXCLUDED.enabled WHERE NOT $6",
    )
    .bind(form)
    .bind(spec.fields)
    .bind(spec.honeypot)
    .bind(spec.pow_max)
    .bind(spec.enabled)
    .bind(create_only)
    .execute(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(result.rows_affected() == 1)
}

/// Definitions.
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

/// Deletes the form and all its submissions; `false` if missing.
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

/// The inbox (`spam = false`) or the spam box, newest first.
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

/// Moves a submission between the inbox and the spam box; `false` if missing.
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

/// Deletes a submission; `false` if missing.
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
