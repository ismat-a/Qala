//! Data API: filtered reads on a single table (keyset or offset pagination), insert, update,
//! delete. Values never enter the SQL text: the JSON parameter is converted to the table's row
//! type with `json_populate_record`, and column names are only `Ident`s from the catalog.
//! The response is JSON text produced by PostgreSQL; Rust passes it on without parsing.

use std::borrow::Cow;

use qala_types::Ident;
use serde_json::{Map, Value};

use crate::ctx::{Ctx, RoleState};
use crate::error::DbError;
use crate::pool::TenantPool;
use crate::schema_cache::{Table, exposed_table};
use crate::scoped_tx::ScopedTx;

pub use qala_query::{DEFAULT_LIMIT, Filter, MAX_FILTERS, MAX_LIMIT, Op, QueryError, Select};

impl From<QueryError> for DbError {
    fn from(e: QueryError) -> Self {
        DbError::InvalidQuery(e.0)
    }
}

/// ` ORDER BY ...` (columns are validated against the catalog) or empty text.
fn order_sql(q: &Select, t: &Table) -> Result<String, DbError> {
    let parts = q
        .order
        .iter()
        .map(|(name, desc)| {
            column(t, name).map(|c| format!("_t.{c} {}", if *desc { "DESC" } else { "ASC" }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(if parts.is_empty() {
        String::new()
    } else {
        format!(" ORDER BY {}", parts.join(", "))
    })
}

fn invalid(msg: impl Into<Cow<'static, str>>) -> DbError {
    DbError::InvalidQuery(msg.into())
}

fn column<'t>(table: &'t Table, name: &str) -> Result<&'t Ident, DbError> {
    table
        .column(name)
        .ok_or_else(|| invalid(format!("unknown column: {name}")))
}

/// Filters: a JSON array parameter (each filter's value in its own object) and
/// `_t.column > (json_populate_record(NULL::table, $p -> i)).column` conditions. PostgreSQL casts
/// the value to the row type; the expression is constant, so it matches an index (keyset
/// pagination).
pub(crate) fn filters_sql(
    t: &Table,
    filters: &[Filter],
    param: u8,
) -> Result<(Value, String), DbError> {
    let name = t.name();
    let mut values = Vec::new();
    let mut conds = String::new();
    for f in filters {
        let c = column(t, &f.column)?;
        let (op, value) = f.op.sql();
        match value {
            None => conds.push_str(&format!(" AND _t.{c} {op}")),
            Some(v) => {
                let i = values.len();
                conds.push_str(&format!(
                    " AND _t.{c} {op} (json_populate_record(NULL::public.{name}, ${param}::json -> {i})).{c}"
                ));
                let mut obj = Map::new();
                obj.insert(c.name().to_owned(), Value::String(v.to_owned()));
                values.push(Value::Object(obj));
            }
        }
    }
    Ok((Value::Array(values), conds))
}

/// Exposed tables and columns the context's role can access (MCP `list_tables`, schema
/// resource).
pub async fn tables<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    only: Option<&str>,
) -> Result<String, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let out = crate::schema_cache::describe(&mut tx, only).await?;
    tx.commit().await?;
    Ok(out)
}

/// Rows as JSON array text.
// shortcut: there is a row limit but no response byte limit (1000 rows with large columns become
// one JSON value); add a byte budget once tables with large rows show up. PATCH / DELETE also
// return every matching row.
pub async fn select<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
    q: &Select,
) -> Result<String, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let t = exposed_table(&mut tx, table).await?;
    let order = order_sql(q, &t)?;
    let (filter, conds) = filters_sql(&t, &q.filters, 1)?;
    let name = t.name();
    let sql = format!(
        "SELECT coalesce(json_agg(_q), '[]')::text FROM (
           SELECT _t.* FROM public.{name} _t
           WHERE true{conds}{order} LIMIT $2 OFFSET $3) _q"
    );
    let rows: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(filter.to_string())
        .bind(i64::from(q.limit.unwrap_or(DEFAULT_LIMIT)))
        .bind(i64::from(q.offset.unwrap_or(0)))
        .fetch_one(tx.conn())
        .await?;
    tx.commit().await?;
    Ok(rows)
}

/// Inserts one row; returns the inserted row (as visible under RLS) as JSON object text.
/// For `RETURNING` the role also needs `SELECT` privilege and a policy on the table.
// Note: unique constraints are checked independently of RLS; a 409 reveals that the value exists
// in a hidden row. For sensitive values, define uniqueness together with the owner column.
pub async fn insert<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
    row: &Map<String, Value>,
) -> Result<String, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let out = insert_in(&mut tx, table, row).await?;
    tx.commit().await?;
    Ok(out)
}

/// [`insert`] inside an open transaction (the caller commits).
pub async fn insert_in(
    tx: &mut ScopedTx,
    table: &str,
    row: &Map<String, Value>,
) -> Result<String, DbError> {
    if row.is_empty() {
        return Err(invalid(
            "body must be a JSON object with at least one column",
        ));
    }
    let t = exposed_table(tx, table).await?;
    let cols = row
        .keys()
        .map(|k| column(&t, k).map(ToString::to_string))
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    let name = t.name();
    let sql = format!(
        "WITH _r AS (
           INSERT INTO public.{name} ({cols})
           SELECT {cols} FROM json_populate_record(NULL::public.{name}, $1::json)
           RETURNING *)
         SELECT row_to_json(_r)::text FROM _r"
    );
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(Value::Object(row.clone()).to_string())
        .fetch_one(tx.conn())
        .await?)
}

/// Updates the rows matching the filter; returns the updated rows as JSON array text.
/// A call without a filter is rejected, so the whole table is not overwritten by mistake.
pub async fn update<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
    q: &Select,
    row: &Map<String, Value>,
) -> Result<String, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let out = update_in(&mut tx, table, q, row).await?;
    tx.commit().await?;
    Ok(out)
}

/// [`update`] inside an open transaction (the caller commits).
pub async fn update_in(
    tx: &mut ScopedTx,
    table: &str,
    q: &Select,
    row: &Map<String, Value>,
) -> Result<String, DbError> {
    if row.is_empty() {
        return Err(invalid(
            "body must be a JSON object with at least one column",
        ));
    }
    q.only_filters()?;
    if q.filters.is_empty() {
        return Err(invalid("update requires at least one filter"));
    }
    let t = exposed_table(tx, table).await?;
    let sets = row
        .keys()
        .map(|k| column(&t, k).map(|c| format!("{c} = _b.{c}")))
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    let (filter, conds) = filters_sql(&t, &q.filters, 2)?;
    let name = t.name();
    let sql = format!(
        "WITH _r AS (
           UPDATE public.{name} _t SET {sets}
           FROM json_populate_record(NULL::public.{name}, $1::json) _b
           WHERE true{conds}
           RETURNING _t.*)
         SELECT coalesce(json_agg(_r), '[]')::text FROM _r"
    );
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(Value::Object(row.clone()).to_string())
        .bind(filter.to_string())
        .fetch_one(tx.conn())
        .await?)
}

/// Deletes the rows matching the filter; returns the deleted rows as JSON array text.
pub async fn delete<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
    q: &Select,
) -> Result<String, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let out = delete_in(&mut tx, table, q).await?;
    tx.commit().await?;
    Ok(out)
}

/// [`delete`] inside an open transaction (the caller commits).
pub async fn delete_in(tx: &mut ScopedTx, table: &str, q: &Select) -> Result<String, DbError> {
    q.only_filters()?;
    if q.filters.is_empty() {
        return Err(invalid("delete requires at least one filter"));
    }
    let t = exposed_table(tx, table).await?;
    let (filter, conds) = filters_sql(&t, &q.filters, 1)?;
    let name = t.name();
    let sql = format!(
        "WITH _r AS (
           DELETE FROM public.{name} _t
           WHERE true{conds}
           RETURNING _t.*)
         SELECT coalesce(json_agg(_r), '[]')::text FROM _r"
    );
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(filter.to_string())
        .fetch_one(tx.conn())
        .await?)
}
