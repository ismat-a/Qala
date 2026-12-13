//! Vektör benzerlik araması (pgvector). Çağıranın rolüyle ve RLS altında, Data API'ye açık
//! tablolarda çalışır: `ORDER BY kolon <işleç> $vektör LIMIT n`. Kolon tipi katalogdan denetlenir,
//! boyut uyuşmazlığı sorgudan önce 400 döner. `hnsw` / `ivfflat` indeksi varsa PostgreSQL kullanır.

use serde_json::{Map, Value};

use crate::ctx::{Ctx, RoleState};
use crate::error::DbError;
use crate::pool::TenantPool;
use crate::rest::{Select, filters_sql};
use crate::schema_cache::exposed_table;

/// En fazla boyut (pgvector `vector` sınırı).
pub const MAX_DIMS: usize = 16_000;
pub const DEFAULT_K: u32 = 10;
pub const MAX_K: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    /// `<=>`, 0 (aynı yön) .. 2.
    Cosine,
    /// `<->`, Öklid uzaklığı.
    L2,
    /// `<#>`, negatif iç çarpım (küçük olan daha benzer).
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
    /// Yalnızca kolon filtreleri (`order` / `limit` / `offset` yok).
    pub filter: Select,
    /// Bu uzaklıktan büyük sonuçlar elenir.
    pub max_distance: Option<f64>,
}

fn invalid(msg: impl Into<std::borrow::Cow<'static, str>>) -> DbError {
    DbError::InvalidQuery(msg.into())
}

/// En benzer satırlar, JSON dizi metni olarak; her satırda `_distance`, aranan kolon çıkarılmış.
pub async fn search<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
    q: &VectorQuery,
) -> Result<String, DbError> {
    if q.embedding.is_empty() || q.embedding.len() > MAX_DIMS {
        return Err(invalid(format!("vektör 1..{MAX_DIMS} boyutlu olmalı")));
    }
    if q.embedding.iter().any(|x| !x.is_finite()) {
        return Err(invalid("vektörde NaN / sonsuz değer olamaz"));
    }
    if !q.filter.order.is_empty() || q.filter.limit.is_some() || q.filter.offset.is_some() {
        return Err(invalid("filter yalnızca kolon koşulu alır"));
    }
    if let Some(d) = q.max_distance
        && !d.is_finite()
    {
        return Err(invalid("max_distance sayı olmalı"));
    }
    let mut tx = pool.begin(ctx).await?;
    let t = exposed_table(&mut tx, table).await?;
    let col = t
        .column(&q.column)
        .ok_or_else(|| invalid(format!("bilinmeyen kolon: {}", q.column)))?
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
                    "kolon {dims} boyutlu, vektör {} boyutlu",
                    q.embedding.len()
                )));
            }
        }
        _ => return Err(invalid(format!("{} bir vector kolonu değil", q.column))),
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

/// İstek gövdesi `filter` nesnesini (`{"kolon": "eq.değer"}`) `Select`'e çevirir.
pub fn filter_from_json(v: Option<&Map<String, Value>>) -> Result<Select, DbError> {
    let mut params = Vec::new();
    for (k, v) in v.into_iter().flatten() {
        if matches!(k.as_str(), "order" | "limit" | "offset") {
            return Err(invalid("filter yalnızca kolon koşulu alır"));
        }
        let s = v
            .as_str()
            .ok_or_else(|| invalid("filter değerleri metin olmalı (ör. \"eq.5\")"))?;
        params.push((k.clone(), s.to_owned()));
    }
    Select::from_query(params)
}
