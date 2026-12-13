//! Storage object records (`storage.objects`), under the caller's role and RLS.
//! File bytes are not here but in `qala-server`'s disk store; the record and the file are linked
//! in this order: the file is written to a temp path → the record is inserted (RLS check) → the
//! file is moved into place → commit. Without a commit the file is deleted; if a crash lands in
//! between, a file without a record is an orphan.

use uuid::Uuid;

use crate::ctx::{Ctx, RoleState};
use crate::error::DbError;
use crate::pool::TenantPool;

#[derive(Debug, Clone)]
pub struct Bucket {
    pub public: bool,
    pub max_bytes: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct Object {
    pub id: Uuid,
    pub size: i64,
    pub content_type: String,
    pub public: bool,
}

/// A new object.
#[derive(Debug)]
pub struct NewObject<'a> {
    pub id: Uuid,
    pub bucket: &'a str,
    pub name: &'a str,
    pub size: i64,
    pub content_type: &'a str,
    pub sha256: &'a [u8],
}

pub async fn bucket<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    bucket: &str,
) -> Result<Bucket, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let row: Option<(bool, Option<i64>)> =
        sqlx::query_as("SELECT public, max_bytes FROM storage.buckets WHERE id = $1")
            .bind(bucket)
            .fetch_optional(tx.conn())
            .await?;
    tx.commit().await?;
    let (public, max_bytes) = row.ok_or(DbError::TableNotFound)?;
    Ok(Bucket { public, max_bytes })
}

/// Inserts the record, puts the file in place with `place`, then commits. 409 if an object with
/// the same name exists.
pub async fn insert<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    obj: &NewObject<'_>,
    place: impl FnOnce() -> std::io::Result<()>,
) -> Result<String, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let row: String = sqlx::query_scalar(
        "INSERT INTO storage.objects (id, bucket, name, size, content_type, sha256)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING json_build_object('id', id, 'bucket', bucket, 'name', name, 'owner', owner,
                                     'size', size, 'content_type', content_type,
                                     'created_at', created_at)::text",
    )
    .bind(obj.id)
    .bind(obj.bucket)
    .bind(obj.name)
    .bind(obj.size)
    .bind(obj.content_type)
    .bind(obj.sha256)
    .fetch_one(tx.conn())
    .await?;
    place().map_err(sqlx::Error::Io)?;
    tx.commit().await?;
    Ok(row)
}

/// The object as visible under RLS; otherwise `TableNotFound` (404).
pub async fn get<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    bucket: &str,
    name: &str,
) -> Result<Object, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let row: Option<(Uuid, i64, String, bool)> = sqlx::query_as(
        "SELECT o.id, o.size, o.content_type, b.public
         FROM storage.objects o JOIN storage.buckets b ON b.id = o.bucket
         WHERE o.bucket = $1 AND o.name = $2",
    )
    .bind(bucket)
    .bind(name)
    .fetch_optional(tx.conn())
    .await?;
    tx.commit().await?;
    let (id, size, content_type, public) = row.ok_or(DbError::TableNotFound)?;
    Ok(Object {
        id,
        size,
        content_type,
        public,
    })
}

/// Deletes the record; returns the deleted object's id (the file is deleted after commit).
pub async fn delete<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    bucket: &str,
    name: &str,
) -> Result<Uuid, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let id: Option<Uuid> = sqlx::query_scalar(
        "DELETE FROM storage.objects WHERE bucket = $1 AND name = $2 RETURNING id",
    )
    .bind(bucket)
    .bind(name)
    .fetch_optional(tx.conn())
    .await?;
    tx.commit().await?;
    id.ok_or(DbError::TableNotFound)
}

/// Visible objects in the bucket starting with `prefix`, by name; JSON array text.
pub async fn list<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    bucket: &str,
    prefix: &str,
    limit: i64,
    offset: i64,
) -> Result<String, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let out: String = sqlx::query_scalar(
        "SELECT coalesce(json_agg(o ORDER BY o.name), '[]')::text FROM (
           SELECT id, name, owner, size, content_type, created_at FROM storage.objects
           WHERE bucket = $1 AND starts_with(name, $2)
           ORDER BY name LIMIT $3 OFFSET $4) o",
    )
    .bind(bucket)
    .bind(prefix)
    .bind(limit)
    .bind(offset)
    .fetch_one(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(out)
}
