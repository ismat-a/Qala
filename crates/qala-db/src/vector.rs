//! Vector similarity search (pgvector). Runs with the caller's role and under RLS, on tables
//! exposed by the Data API: `ORDER BY column <operator> $vector LIMIT n`. The column type is
//! checked against the catalog, and a dimension mismatch returns 400 before the query. PostgreSQL
//! uses an `hnsw` / `ivfflat` index if there is one.

use serde_json::{Map, Value};

use crate::ctx::{Ctx, RoleState};
use crate::error::DbError;
use crate::pool::TenantPool;
use crate::rest::{Select, filters_sql};
use crate::schema_cache::exposed_table;

/// Maximum dimensions (pgvector `vector` limit).
pub const MAX_DIMS: usize = 16_000;
pub const DEFAULT_K: u32 = 10;
pub const MAX_K: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    /// `<=>`, 0 (same direction) .. 2.
    Cosine,
    /// `<->`, Euclidean distance.
    L2,
    /// `<#>`, negative inner product (smaller is more similar).
    InnerProduct,
}

impl Metric {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "cosine" => Self::Cosine,
            "l2" => Self::L2,
            "inner_product" => Self::InnerProduct,
            _ => return None,
        })
    }

    fn op(self) -> &'static str {
        match self {
            Self::Cosine => "<=>",
            Self::L2 => "<->",
            Self::InnerProduct => "<#>",
        }
    }
}

#[derive(Debug)]
pub struct VectorQuery {
    pub column: String,
    pub embedding: Vec<f32>,
    pub metric: Metric,
    pub k: u32,
    /// Column filters only (no `order` / `limit` / `offset`).
    pub filter: Select,
    /// Results farther than this distance are dropped.
    pub max_distance: Option<f64>,
}

fn invalid(msg: impl Into<std::borrow::Cow<'static, str>>) -> DbError {
    DbError::InvalidQuery(msg.into())
}

/// The most similar rows as JSON array text; each row has `_distance` and omits the searched
/// column.
pub async fn search<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
    q: &VectorQuery,
) -> Result<String, DbError> {
    if q.embedding.is_empty() || q.embedding.len() > MAX_DIMS {
        return Err(invalid(format!(
            "vector must have 1..{MAX_DIMS} dimensions"
        )));
    }
    if q.embedding.iter().any(|x| !x.is_finite()) {
        return Err(invalid("vector cannot contain NaN / infinite values"));
    }
    if !q.filter.order.is_empty() || q.filter.limit.is_some() || q.filter.offset.is_some() {
        return Err(invalid("filter only accepts column conditions"));
    }
    if let Some(d) = q.max_distance
        && !d.is_finite()
    {
        return Err(invalid("max_distance must be a number"));
    }
    let mut tx = pool.begin(ctx).await?;
    let t = exposed_table(&mut tx, table).await?;
    let col = t
        .column(&q.column)
        .ok_or_else(|| invalid(format!("unknown column: {}", q.column)))?
        .clone();
    let name = t.name();
    let ty: Option<(String, i32)> = sqlx::query_as(
        "SELECT t.typname::text, a.atttypmod
         FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid
         JOIN pg_namespace n ON n.oid = t.typnamespace
         WHERE a.attrelid = to_regclass(format('public.%I', $1::text)) AND a.attname = $2
           AND NOT a.attisdropped AND n.nspname = 'public'",
    )
    .bind(name.name())
    .bind(col.name())
    .fetch_optional(tx.conn())
    .await?;
    match ty {
        Some((t, dims)) if t == "vector" => {
            if dims > 0 && usize::try_from(dims).ok() != Some(q.embedding.len()) {
                return Err(invalid(format!(
                    "column has {dims} dimensions, vector has {}",
                    q.embedding.len()
                )));
            }
        }
        _ => return Err(invalid(format!("{} is not a vector column", q.column))),
    }
    let (filter, conds) = filters_sql(&t, &q.filter.filters, 1)?;
    let op = q.metric.op();
    let dist = format!("(_t.{col} OPERATOR(public.{op}) $2::text::public.vector)");
    let max = if q.max_distance.is_some() {
        format!(" AND {dist} <= $4")
    } else {
        String::new()
    };
    let sql = format!(
        "SELECT coalesce(json_agg((to_jsonb(_q._r) - $5) || jsonb_build_object('_distance', _q._d)
                          ORDER BY _q._d), '[]')::text
         FROM (SELECT _t AS _r, {dist} AS _d FROM public.{name} _t
               WHERE _t.{col} IS NOT NULL{conds}{max}
               ORDER BY {dist} LIMIT $3) _q"
    );
    let literal = format!(
        "[{}]",
        q.embedding
            .iter()
            .map(f32::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    let rows: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(filter.to_string())
        .bind(literal)
        .bind(i64::from(q.k.clamp(1, MAX_K)))
        .bind(q.max_distance)
        .bind(col.name())
        .fetch_one(tx.conn())
        .await?;
    tx.commit().await?;
    Ok(rows)
}

/// Converts the request body's `filter` object (`{"column": "eq.value"}`) into a `Select`.
pub fn filter_from_json(v: Option<&Map<String, Value>>) -> Result<Select, DbError> {
    let mut params = Vec::new();
    for (k, v) in v.into_iter().flatten() {
        if matches!(k.as_str(), "order" | "limit" | "offset" | "select") {
            return Err(invalid("filter only accepts column conditions"));
        }
        let s = v
            .as_str()
            .ok_or_else(|| invalid("filter values must be strings (e.g. \"eq.5\")"))?;
        params.push((k.clone(), s.to_owned()));
    }
    Ok(Select::from_query(params)?)
}
