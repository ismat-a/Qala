//! The Data API query language, parsed into an AST without touching the database.
//!
//! `?column=op.value&order=column.desc,other&limit=n&offset=m` (PostgREST style). This crate is
//! pure: it has no `sqlx` or `qala-db` dependency, so the compiler keeps parsing apart from IO.
//! Column names stay plain text here; `qala-db` checks each one against the schema catalog and
//! turns it into an `Ident` before any SQL is built. Values never become SQL text.

use std::borrow::Cow;

use qala_types::ApiError;

/// A query string that does not follow the grammar. Maps to `400 invalid_input`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct QueryError(pub Cow<'static, str>);

impl From<QueryError> for ApiError {
    fn from(e: QueryError) -> Self {
        ApiError::InvalidInput(e.0)
    }
}

fn invalid(msg: impl Into<Cow<'static, str>>) -> QueryError {
    QueryError(msg.into())
}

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
    pub fn parse(v: &str) -> Option<Self> {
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
    pub fn sql(&self) -> (&'static str, Option<&str>) {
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
    pub fn from_query(params: Vec<(String, String)>) -> Result<Self, QueryError> {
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
    pub fn only_filters(&self) -> Result<(), QueryError> {
        if self.limit.is_some() || self.offset.is_some() || !self.order.is_empty() {
            return Err(invalid(
                "update and delete only accept column filters (no limit, order, offset)",
            ));
        }
        Ok(())
    }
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
