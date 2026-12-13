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

pub use qala_query::{
    AggFunc, DEFAULT_LIMIT, Filter, Item, MAX_FILTERS, MAX_LIMIT, Op, QueryError, Select,
};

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
    let (filter, conds) = filters_sql(&t, &q.filters, 1)?;
    let name = t.name();
    let limit = i64::from(q.limit.unwrap_or(DEFAULT_LIMIT));
    let offset = i64::from(q.offset.unwrap_or(0));
    let rows: String = match &q.columns {
        None => {
            let order = order_sql(q, &t)?;
            let sql = format!(
                "SELECT coalesce(json_agg(_q), '[]')::text FROM (
                   SELECT _t.* FROM public.{name} _t
                   WHERE true{conds}{order} LIMIT $2 OFFSET $3) _q"
            );
            sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .bind(filter.to_string())
                .bind(limit)
                .bind(offset)
                .fetch_one(tx.conn())
                .await?
        }
        Some(items) => {
            let mut b = Shape::default();
            let (value, tail) = if items.iter().any(|i| matches!(i, Item::Aggregate { .. })) {
                aggregate_sql(&mut b, &t, items, q)?
            } else {
                let order = order_sql(q, &t)?;
                (
                    object_sql(&mut tx, &mut b, &t, "_t", items, 0).await?,
                    order,
                )
            };
            let sql = format!(
                "SELECT coalesce(json_agg(_q.v), '[]')::text FROM (
                   SELECT {value} AS v FROM public.{name} _t
                   WHERE true{conds}{tail} LIMIT $2 OFFSET $3) _q"
            );
            sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .bind(filter.to_string())
                .bind(limit)
                .bind(offset)
                .bind(b.keys)
                .fetch_one(tx.conn())
                .await?
        }
    };
    tx.commit().await?;
    Ok(rows)
}

/// Rows of an embedded one-to-many relation in one response object.
const MAX_EMBEDDED_ROWS: u32 = MAX_LIMIT;
/// `json_build_object` takes at most 100 arguments.
const PAIRS_PER_CALL: usize = 50;

/// State while building a `select=` shape: response keys (bound as the `$4` text array, so an
/// alias never becomes SQL text) and a counter for table aliases.
#[derive(Default)]
struct Shape {
    keys: Vec<String>,
    tables: usize,
}

impl Shape {
    /// `$4[n]`: the parameter that holds `key`.
    fn key(&mut self, key: &str) -> String {
        self.keys.push(key.to_owned());
        format!("$4[{}]", self.keys.len())
    }

    /// A fresh alias for a joined table.
    fn alias(&mut self) -> String {
        self.tables += 1;
        format!("_t{}", self.tables)
    }
}

/// A JSON object from `(key, value)` pairs: `json_build_object` (keeps the order), or for
/// more pairs than one call takes, `jsonb_build_object` chunks merged with `||`.
fn build_object(pairs: Vec<(String, String)>) -> String {
    let args = |chunk: &[(String, String)]| {
        chunk
            .iter()
            .map(|(k, v)| format!("{k}, {v}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if pairs.len() <= PAIRS_PER_CALL {
        return format!("json_build_object({})", args(&pairs));
    }
    let parts: Vec<String> = pairs
        .chunks(PAIRS_PER_CALL)
        .map(|c| format!("jsonb_build_object({})", args(c)))
        .collect();
    format!("({})", parts.join(" || "))
}

/// How an embedded table is joined to the table that names it.
struct Join {
    /// `true`: this row points at one row there (many-to-one); `false`: rows there point at this
    /// row (one-to-many).
    to_one: bool,
    /// `(column here, column there)` pairs.
    columns: Vec<(Ident, Ident)>,
}

/// Picks the foreign key between `from` and `to`, by constraint name when `hint` is given.
async fn find_join(
    tx: &mut ScopedTx,
    from: &Table,
    to: &Table,
    hint: Option<&str>,
) -> Result<Join, DbError> {
    let (here, there) = (from.name().name(), to.name().name());
    let mut found = Vec::new();
    for fk in crate::schema_cache::foreign_keys(tx, here).await? {
        if hint.is_some_and(|h| h != fk.name) {
            continue;
        }
        // A self-reference (`parent_id -> id`) embeds the row it points at.
        let to_one = if fk.from == here && fk.to == there {
            true
        } else if fk.from == there && fk.to == here {
            false
        } else {
            continue;
        };
        let (mine, theirs) = if to_one {
            (&fk.from_columns, &fk.to_columns)
        } else {
            (&fk.to_columns, &fk.from_columns)
        };
        let columns = mine
            .iter()
            .zip(theirs)
            .map(|(a, b)| Ok((column(from, a)?.clone(), column(to, b)?.clone())))
            .collect::<Result<Vec<_>, DbError>>()?;
        found.push(Join { to_one, columns });
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(invalid(format!(
            "select: no foreign key joins {here} and {there}"
        ))),
        _ => Err(invalid(format!(
            "select: {here} and {there} are joined by more than one foreign key; name one with \
             {there}!constraint(...)"
        ))),
    }
}

type BoxFut<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// The JSON object for one row of `t` (aliased `alias`) shaped by `items`.
fn object_sql<'a>(
    tx: &'a mut ScopedTx,
    b: &'a mut Shape,
    t: &'a Table,
    alias: &'a str,
    items: &'a [Item],
    depth: usize,
) -> BoxFut<'a, Result<String, DbError>> {
    Box::pin(async move {
        let mut pairs = Vec::new();
        for item in items {
            match item {
                Item::Star => {
                    for c in t.columns() {
                        pairs.push((b.key(c.name()), format!("{alias}.{c}")));
                    }
                }
                Item::Column { name, alias: key } => {
                    let c = column(t, name)?;
                    pairs.push((
                        b.key(key.as_deref().unwrap_or(name)),
                        format!("{alias}.{c}"),
                    ));
                }
                Item::Embed {
                    relation,
                    hint,
                    alias: key,
                    items,
                } => {
                    let other = exposed_table(tx, relation).await.map_err(|e| match e {
                        DbError::TableNotFound => {
                            invalid(format!("select: unknown relation {relation}"))
                        }
                        e => e,
                    })?;
                    let join = find_join(tx, t, &other, hint.as_deref()).await?;
                    let inner_alias = b.alias();
                    let on = join
                        .columns
                        .iter()
                        .map(|(here, there)| format!("{inner_alias}.{there} = {alias}.{here}"))
                        .collect::<Vec<_>>()
                        .join(" AND ");
                    let k = b.key(key.as_deref().unwrap_or(relation));
                    let value = object_sql(tx, b, &other, &inner_alias, items, depth + 1).await?;
                    let other_name = other.name();
                    let sql = if join.to_one {
                        format!(
                            "(SELECT {value} FROM public.{other_name} {inner_alias} \
                             WHERE {on} LIMIT 1)"
                        )
                    } else {
                        format!(
                            "(SELECT coalesce(json_agg(_e{d}.v), '[]') FROM (SELECT {value} AS v \
                             FROM public.{other_name} {inner_alias} WHERE {on} \
                             LIMIT {MAX_EMBEDDED_ROWS}) _e{d})",
                            d = depth
                        )
                    };
                    pairs.push((k, sql));
                }
                Item::Aggregate { .. } => {
                    return Err(invalid(
                        "select: aggregates are only allowed at the top level",
                    ));
                }
            }
        }
        if pairs.is_empty() {
            return Err(invalid("select: nothing to select"));
        }
        Ok(build_object(pairs))
    })
}

/// Aggregate mode: plain columns become the groups (`GROUP BY`), so `select=status,count()`
/// counts rows per status. Off unless the table's comment contains `qala:aggregates`, because a
/// sum over rows the caller can read is still more than a page of them.
fn aggregate_sql(
    b: &mut Shape,
    t: &Table,
    items: &[Item],
    q: &Select,
) -> Result<(String, String), DbError> {
    if !t.aggregates() {
        return Err(invalid(
            "select: aggregates are not enabled for this table (COMMENT ON TABLE ... IS \
             'qala:aggregates')",
        ));
    }
    let mut pairs = Vec::new();
    let mut groups: Vec<&Ident> = Vec::new();
    for item in items {
        match item {
            Item::Column { name, alias } => {
                let c = column(t, name)?;
                pairs.push((b.key(alias.as_deref().unwrap_or(name)), format!("_t.{c}")));
                if !groups.contains(&c) {
                    groups.push(c);
                }
            }
            Item::Aggregate {
                func,
                column: col,
                alias,
            } => {
                let arg = match col {
                    None => "*".to_owned(),
                    Some(name) => format!("_t.{}", column(t, name)?),
                };
                let f = func.name();
                pairs.push((b.key(alias.as_deref().unwrap_or(f)), format!("{f}({arg})")));
            }
            Item::Star | Item::Embed { .. } => {
                return Err(invalid(
                    "select: aggregates can be combined with plain columns only",
                ));
            }
        }
    }
    for (name, _) in &q.order {
        if !groups.iter().any(|g| g.name() == name) {
            return Err(invalid(format!(
                "select: with aggregates, order only by a grouped column ({name} is not one)"
            )));
        }
    }
    let mut tail = String::new();
    if !groups.is_empty() {
        let g: Vec<String> = groups.iter().map(|c| format!("_t.{c}")).collect();
        tail.push_str(&format!(" GROUP BY {}", g.join(", ")));
    }
    tail.push_str(&order_sql(q, t)?);
    Ok((build_object(pairs), tail))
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
