//! Veri API'sinin en küçük hali: tek tabloda eşitlik filtreli okuma ve tek satır ekleme.
//! Değerler hiçbir zaman SQL metnine girmez: JSON parametresi `json_populate_record` ile
//! tablonun satır tipine çevrilir, kolon adları yalnızca katalogdan gelen `Ident`'lerdir.
//! Yanıt PostgreSQL'in ürettiği JSON metnidir; Rust ayrıştırmadan iletir.

use std::borrow::Cow;

use qala_types::Ident;
use serde_json::{Map, Value};

use crate::ctx::{Ctx, RoleState};
use crate::error::DbError;
use crate::pool::TenantPool;
use crate::schema_cache::{Table, exposed_table};

pub const DEFAULT_LIMIT: u32 = 100;
pub const MAX_LIMIT: u32 = 1000;

// shortcut: `offset` büyüdükçe yavaşlar (PostgreSQL atlanan satırları yine okur); keyset sayfalama gelince `offset` kalır, büyük tablolarda önerilmez.
/// `?kolon=eq.değer&order=kolon.desc,diğer&limit=n&offset=m` biçimindeki sorgu parametreleri.
#[derive(Debug, Default)]
pub struct Select {
    pub eq: Vec<(String, String)>,
    /// `(kolon, azalan mı)`
    pub order: Vec<(String, bool)>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

impl Select {
    /// PostgREST biçimi; şimdilik yalnızca `eq.`.
    pub fn from_query(params: Vec<(String, String)>) -> Result<Self, DbError> {
        let mut s = Self::default();
        for (k, v) in params {
            if k == "order" {
                for part in v.split(',') {
                    let (col, dir) = part.split_once('.').unwrap_or((part, "asc"));
                    let desc = match dir {
                        "asc" => false,
                        "desc" => true,
                        _ => return Err(invalid("sıra yönü asc veya desc olmalı")),
                    };
                    s.order.push((col.to_owned(), desc));
                }
            } else if k == "offset" {
                s.offset = Some(v.parse().map_err(|_| invalid("offset sayı olmalı"))?);
            } else if k == "limit" {
                let n: u32 = v.parse().map_err(|_| invalid("limit sayı olmalı"))?;
                s.limit = Some(n.clamp(1, MAX_LIMIT));
            } else {
                let v = v
                    .strip_prefix("eq.")
                    .ok_or_else(|| invalid("filtre biçimi: kolon=eq.değer"))?;
                // İki değer tek JSON alanına düşer, son değer kazanırdı.
                if s.eq.iter().any(|(c, _)| *c == k) {
                    return Err(invalid(format!("aynı kolona birden çok filtre: {k}")));
                }
                s.eq.push((k, v.to_owned()));
            }
        }
        Ok(s)
    }
}

impl Select {
    /// Yazma uçları yalnızca filtre alır: `limit` / `order` / `offset` sessizce yok sayılırsa
    /// istemci tüm eşleşen satırları değiştirdiğini fark etmez.
    fn only_filters(&self) -> Result<(), DbError> {
        if self.limit.is_some() || self.offset.is_some() || !self.order.is_empty() {
            return Err(invalid(
                "güncelleme ve silme yalnızca kolon=eq.değer filtresi alır",
            ));
        }
        Ok(())
    }

    /// ` ORDER BY ...` (kolonlar katalogdan doğrulanır) veya boş metin.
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
        .ok_or_else(|| invalid(format!("bilinmeyen kolon: {name}")))
}

/// `eq` filtresi: JSON parametresi ve `_t.kolon = _f.kolon` koşulları (`_t` tablo, `_f` filtre kaydı).
fn eq_filter(t: &Table, eq: &[(String, String)]) -> Result<(Value, String), DbError> {
    let mut filter = Map::new();
    let mut conds = String::new();
    for (name, value) in eq {
        let c = column(t, name)?;
        conds.push_str(&format!(" AND _t.{c} = _f.{c}"));
        filter.insert(c.name().to_owned(), Value::String(value.clone()));
    }
    Ok((Value::Object(filter), conds))
}

/// Satırlar, JSON dizi metni olarak.
// shortcut: satır sınırı var, yanıt bayt sınırı yok (büyük kolonlu 1000 satır tek JSON değeri olur);
// büyük satırlı tablolar görülünce bayt bütçesi. PATCH / DELETE de eşleşen tüm satırları döndürür.
pub async fn select<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
    q: &Select,
) -> Result<String, DbError> {
    let mut tx = pool.begin(ctx).await?;
    let t = exposed_table(&mut tx, table).await?;
    let order = q.order_sql(&t)?;
    let (filter, conds) = eq_filter(&t, &q.eq)?;
    let name = t.name();
    let sql = format!(
        "SELECT coalesce(json_agg(_q), '[]')::text FROM (
           SELECT _t.* FROM public.{name} _t, json_populate_record(NULL::public.{name}, $1::json) _f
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

/// Tek satır ekler; eklenen satır (RLS'in gösterdiği haliyle) JSON nesne metni olarak döner.
/// `RETURNING` için rolün tabloda `SELECT` yetkisi ve politikası da olmalı.
// Not: benzersizlik kısıtı RLS'ten bağımsız denetlenir; 409, gizli bir satırda değerin varlığını
// gösterir. Hassas değerlerde benzersizlik sahiplik kolonuyla birlikte tanımlanmalı.
pub async fn insert<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
    row: &Map<String, Value>,
) -> Result<String, DbError> {
    if row.is_empty() {
        return Err(invalid("gövde en az bir kolon içeren JSON nesnesi olmalı"));
    }
    let mut tx = pool.begin(ctx).await?;
    let t = exposed_table(&mut tx, table).await?;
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
    let out: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(Value::Object(row.clone()).to_string())
        .fetch_one(tx.conn())
        .await?;
    tx.commit().await?;
    Ok(out)
}

/// Filtreyi sağlayan satırları günceller; güncellenen satırlar JSON dizi metni olarak döner.
/// Filtresiz çağrı reddedilir: yanlışlıkla tüm tabloyu ezmek istenmez.
pub async fn update<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
    q: &Select,
    row: &Map<String, Value>,
) -> Result<String, DbError> {
    if row.is_empty() {
        return Err(invalid("gövde en az bir kolon içeren JSON nesnesi olmalı"));
    }
    q.only_filters()?;
    if q.eq.is_empty() {
        return Err(invalid("güncelleme için en az bir filtre gerekli"));
    }
    let mut tx = pool.begin(ctx).await?;
    let t = exposed_table(&mut tx, table).await?;
    let sets = row
        .keys()
        .map(|k| column(&t, k).map(|c| format!("{c} = _b.{c}")))
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    let (filter, conds) = eq_filter(&t, &q.eq)?;
    let name = t.name();
    let sql = format!(
        "WITH _r AS (
           UPDATE public.{name} _t SET {sets}
           FROM json_populate_record(NULL::public.{name}, $1::json) _b,
                json_populate_record(NULL::public.{name}, $2::json) _f
           WHERE true{conds}
           RETURNING _t.*)
         SELECT coalesce(json_agg(_r), '[]')::text FROM _r"
    );
    let out: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(Value::Object(row.clone()).to_string())
        .bind(filter.to_string())
        .fetch_one(tx.conn())
        .await?;
    tx.commit().await?;
    Ok(out)
}

/// Filtreyi sağlayan satırları siler; silinen satırlar JSON dizi metni olarak döner.
pub async fn delete<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
    q: &Select,
) -> Result<String, DbError> {
    q.only_filters()?;
    if q.eq.is_empty() {
        return Err(invalid("silme için en az bir filtre gerekli"));
    }
    let mut tx = pool.begin(ctx).await?;
    let t = exposed_table(&mut tx, table).await?;
    let (filter, conds) = eq_filter(&t, &q.eq)?;
    let name = t.name();
    let sql = format!(
        "WITH _r AS (
           DELETE FROM public.{name} _t
           USING json_populate_record(NULL::public.{name}, $1::json) _f
           WHERE true{conds}
           RETURNING _t.*)
         SELECT coalesce(json_agg(_r), '[]')::text FROM _r"
    );
    let out: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(filter.to_string())
        .fetch_one(tx.conn())
        .await?;
    tx.commit().await?;
    Ok(out)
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
        assert_eq!(q.eq, vec![("owner".to_owned(), "abc".to_owned())]);
        assert_eq!(q.limit, Some(MAX_LIMIT));
        assert!(Select::from_query(vec![("a".into(), "gt.1".into())]).is_err());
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
        let twice = vec![("id".into(), "eq.1".into()), ("id".into(), "eq.2".into())];
        assert!(Select::from_query(twice).is_err());
    }
}
