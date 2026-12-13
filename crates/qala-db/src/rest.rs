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

pub const DEFAULT_LIMIT: u32 = 100;
pub const MAX_LIMIT: u32 = 1000;

/// Query parameters of the form `?column=op.value&order=column.desc,other&limit=n&offset=m`.
///
/// Pagination: on large tables use keyset (`order=id&id=gt.<last id>&limit=n`) instead of
/// `offset`; `offset` still reads the skipped rows.
#[derive(Debug, Default)]
pub struct Select {
    pub filters: Vec<Filter>,
    /// `(column, descending)`
    pub order: Vec<(String, bool)>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

/// A single column condition. The value arrives as text; PostgreSQL casts it to the column type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    pub column: String,
    pub op: Op,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Eq(String),
    Neq(String),
    Gt(String),
    Gte(String),
    Lt(String),
    Lte(String),
    IsNull,
    NotNull,
}

impl Op {
    /// PostgREST format: `eq.`, `neq.`, `gt.`, `gte.`, `lt.`, `lte.`, `is.null`, `not.is.null`.
    fn parse(v: &str) -> Option<Self> {
        if v == "is.null" {
            return Some(Self::IsNull);
        }
        if v == "not.is.null" {
            return Some(Self::NotNull);
        }
        let (op, value) = v.split_once('.')?;
        let value = value.to_owned();
        Some(match op {
            "eq" => Self::Eq(value),
            "neq" => Self::Neq(value),
            "gt" => Self::Gt(value),
            "gte" => Self::Gte(value),
            "lt" => Self::Lt(value),
            "lte" => Self::Lte(value),
            _ => return None,
        })
    }

    /// `(SQL operator, value)`; the value is `None` for operators without one.
    fn sql(&self) -> (&'static str, Option<&str>) {
        match self {
            Self::Eq(v) => ("=", Some(v)),
            Self::Neq(v) => ("<>", Some(v)),
            Self::Gt(v) => (">", Some(v)),
            Self::Gte(v) => (">=", Some(v)),
            Self::Lt(v) => ("<", Some(v)),
            Self::Lte(v) => ("<=", Some(v)),
            Self::IsNull => ("IS NULL", None),
            Self::NotNull => ("IS NOT NULL", None),
        }
    }
}

/// Maximum filters per request (each is one `json_populate_record` call).
pub const MAX_FILTERS: usize = 32;

impl Select {
    pub fn from_query(params: Vec<(String, String)>) -> Result<Self, DbError> {
        let mut s = Self::default();
        for (k, v) in params {
            if k == "order" {
                for part in v.split(',') {
                    let (col, dir) = part.split_once('.').unwrap_or((part, "asc"));
                    let desc = match dir {
                        "asc" => false,
                        "desc" => true,
                        _ => return Err(invalid("sort direction must be asc or desc")),
                    };
                    s.order.push((col.to_owned(), desc));
                }
            } else if k == "offset" {
                s.offset = Some(v.parse().map_err(|_| invalid("offset must be a number"))?);
            } else if k == "limit" {
                let n: u32 = v.parse().map_err(|_| invalid("limit must be a number"))?;
                s.limit = Some(n.clamp(1, MAX_LIMIT));
            } else {
                let op = Op::parse(&v).ok_or_else(|| {
                    invalid(
                        "filter format: column=eq|neq|gt|gte|lt|lte.value, is.null, not.is.null",
                    )
                })?;
                if s.filters.len() == MAX_FILTERS {
                    return Err(invalid("too many filters"));
                }
                s.filters.push(Filter { column: k, op });
            }
        }
        Ok(s)
    }
}

impl Select {
    /// Write endpoints accept filters only: if `limit` / `order` / `offset` were silently
    /// ignored, the client would not notice that it changed every matching row.
    fn only_filters(&self) -> Result<(), DbError> {
        if self.limit.is_some() || self.offset.is_some() || !self.order.is_empty() {
            return Err(invalid(
                "update and delete only accept column filters (no limit, order, offset)",
            ));
        }
        Ok(())
    }

    /// ` ORDER BY ...` (columns are validated against the catalog) or empty text.
    fn order_sql(&self, t: &Table) -> Result<String, DbError> {
        let parts = self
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
    let order = q.order_sql(&t)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_params() {
        let q = Select::from_query(vec![
            ("owner".into(), "eq.abc".into()),
            ("limit".into(), "5000".into()),
        ])
        .unwrap();
        assert_eq!(
            q.filters,
            vec![Filter {
                column: "owner".into(),
                op: Op::Eq("abc".into())
            }]
        );
        assert_eq!(q.limit, Some(MAX_LIMIT));
        let q = Select::from_query(vec![
            ("a".into(), "gt.1".into()),
            ("a".into(), "lte.9".into()),
            ("b".into(), "is.null".into()),
            ("c".into(), "not.is.null".into()),
            ("d".into(), "neq.x.y".into()),
        ])
        .unwrap();
        let ops: Vec<&Op> = q.filters.iter().map(|f| &f.op).collect();
        assert_eq!(
            ops,
            [
                &Op::Gt("1".into()),
                &Op::Lte("9".into()),
                &Op::IsNull,
                &Op::NotNull,
                &Op::Neq("x.y".into())
            ]
        );
        for bad in ["like.a", "is.true", "1", "not.eq.1"] {
            assert!(
                Select::from_query(vec![("a".into(), bad.into())]).is_err(),
                "{bad}"
            );
        }
        let many = (0..=MAX_FILTERS)
            .map(|i| (format!("c{i}"), "eq.1".to_owned()))
            .collect();
        assert!(Select::from_query(many).is_err());
        let q = Select::from_query(vec![
            ("order".into(), "a.desc,b".into()),
            ("offset".into(), "20".into()),
        ])
        .unwrap();
        assert_eq!(
            q.order,
            vec![("a".to_owned(), true), ("b".to_owned(), false)]
        );
        assert_eq!(q.offset, Some(20));
        assert!(q.only_filters().is_err());
        for bad in [("order", "a.up"), ("offset", "-1")] {
            assert!(Select::from_query(vec![(bad.0.into(), bad.1.into())]).is_err());
        }
        assert!(Select::from_query(vec![("limit".into(), "x".into())]).is_err());
    }
}
