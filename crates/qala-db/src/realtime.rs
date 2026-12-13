//! Realtime değişiklik akışı (Faz 5, ilk dilim): `qala.changes` günlüğü, dinleyicinin rolüyle.
//!
//! Günlükte satırın kendisi yok, yalnızca birincil anahtarı var. Her okumada değişen satırlar
//! tabloyla birleştirilir ve RLS dinleyicinin göremediği satırı eler. Sonuç "değişikliğin
//! olduğu andaki" değil "şimdiki" satırdır; sonradan silinmiş satır atlanır.
//! Silme olayında satır artık yok, RLS denetlenemez: yalnızca `service` dinleyiciye gider.

use crate::ctx::{Ctx, RoleState};
use crate::error::DbError;
use crate::pool::TenantPool;
use crate::schema_cache::exposed_table;

/// Bir değişiklik; `record` satırın JSON metni (silmede `None`).
#[derive(Debug, Clone)]
pub struct Change {
    pub id: i64,
    pub op: String,
    pub pk: String,
    pub record: Option<String>,
}

/// Okuma sonucu: gösterilecek değişiklikler ve taranan son kimlik (atlananlar dahil; imleç).
#[derive(Debug, Default)]
pub struct Batch {
    pub changes: Vec<Change>,
    pub cursor: i64,
}

/// Günlüğün şu anki sonu: yeni dinleyici buradan başlar.
pub async fn head<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
) -> Result<i64, DbError> {
    let mut tx = pool.begin(ctx).await?;
    exposed_table(&mut tx, table).await?;
    let id: Option<i64> = sqlx::query_scalar("SELECT max(id) FROM qala.changes")
        .fetch_one(tx.conn())
        .await?;
    tx.commit().await?;
    Ok(id.unwrap_or(0))
}

/// `after`'dan sonraki en çok `limit` değişiklik. Tablo açık değilse 404; tek kolonlu birincil
/// anahtarı yoksa 400.
pub async fn changes<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
    after: i64,
    limit: i64,
    deletes: bool,
) -> Result<Batch, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let t = exposed_table(&mut tx, table).await?;
    let pk: Option<(String, String)> = sqlx::query_as(
        "SELECT min(a.attname)::text, min(format_type(a.atttypid, a.atttypmod))
         FROM pg_catalog.pg_index i
         JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
         WHERE i.indrelid = ('public.' || quote_ident($1))::regclass AND i.indisprimary
         HAVING count(*) = 1",
    )
    .bind(table)
    .fetch_optional(tx.conn())
    .await?;
    let (pk_name, pk_type) = pk.ok_or(DbError::InvalidQuery(
        "realtime için tabloda tek kolonlu birincil anahtar olmalı".into(),
    ))?;
    let col = t
        .column(&pk_name)
        .ok_or(DbError::Inconsistent("birincil anahtar kolonu"))?;
    let name = t.name();
    // pk_type katalogdan gelir (format_type adları gerektiğinde tırnaklar).
    let sql = format!(
        "SELECT c.id, c.op, c.pk,
                CASE WHEN c.op = 'DELETE' THEN NULL ELSE (
                    SELECT to_jsonb(r)::text FROM public.{name} r
                    WHERE r.{col} = CAST(c.pk AS {pk_type})) END
         FROM qala.changes c
         WHERE c.table_name = $1 AND c.id > $2
         ORDER BY c.id LIMIT $3"
    );
    let rows: Vec<(i64, String, String, Option<String>)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(table)
        .bind(after)
        .bind(limit)
        .fetch_all(tx.conn())
        .await?;
    tx.commit().await?;
    let cursor = rows.last().map_or(after, |r| r.0);
    let changes = rows
        .into_iter()
        .filter(|(_, op, _, rec)| {
            if op == "DELETE" {
                deletes
            } else {
                rec.is_some()
            }
        })
        .map(|(id, op, pk, record)| Change { id, op, pk, record })
        .collect();
    Ok(Batch { changes, cursor })
}
