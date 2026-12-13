//! The Data API query language, parsed into an AST without touching the database.
//!
//! `?select=...&column=op.value&order=column.desc,other&limit=n&offset=m` (PostgREST style). This
//! crate is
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
    /// `select=`: the shape of each row; `None` means every column (`*`).
    pub columns: Option<Vec<Item>>,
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
/// Items in one level of `select=` (`json_build_object` takes at most 100 arguments).
pub const MAX_ITEMS: usize = 50;
/// Embedded relations in one request, and how deep they may nest.
pub const MAX_EMBEDS: usize = 8;
pub const MAX_DEPTH: usize = 3;
const MAX_SELECT_LEN: usize = 4096;

/// One entry of `select=`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// `*`: every column of the table.
    Star,
    /// `column` or `alias:column`.
    Column { name: String, alias: Option<String> },
    /// `count()`, `column.sum()`, `alias:column.avg()`...
    Aggregate {
        func: AggFunc,
        /// `None` only for `count()` (all rows).
        column: Option<String>,
        alias: Option<String>,
    },
    /// `relation(...)`, `alias:relation!constraint(...)`: rows of another table joined through a
    /// foreign key; an object (this row points at it) or an array (it points at this row).
    Embed {
        relation: String,
        /// Foreign key constraint name, when two tables are joined in more than one way.
        hint: Option<String>,
        alias: Option<String>,
        items: Vec<Item>,
    },
}

impl Item {
    /// The key of this item in the response object (`None` for `*`).
    pub fn key(&self) -> Option<&str> {
        match self {
            Self::Star => None,
            Self::Column { name, alias } => Some(alias.as_deref().unwrap_or(name)),
            Self::Aggregate { func, alias, .. } => Some(alias.as_deref().unwrap_or(func.name())),
            Self::Embed {
                relation, alias, ..
            } => Some(alias.as_deref().unwrap_or(relation)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggFunc {
    Count,
    Sum,
    Avg,
    Min,
    Max,
}

impl AggFunc {
    pub fn name(self) -> &'static str {
        match self {
            Self::Count => "count",
            Self::Sum => "sum",
            Self::Avg => "avg",
            Self::Min => "min",
            Self::Max => "max",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "count" => Self::Count,
            "sum" => Self::Sum,
            "avg" => Self::Avg,
            "min" => Self::Min,
            "max" => Self::Max,
            _ => return None,
        })
    }
}

/// A column, relation, constraint or alias name: `[A-Za-z_][A-Za-z0-9_]*`, at most 63 bytes.
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn need_name(s: &str, what: &'static str) -> Result<String, QueryError> {
    if name_ok(s) {
        Ok(s.to_owned())
    } else {
        Err(invalid(format!("select: invalid {what} {s:?}")))
    }
}

/// Splits on commas that are not inside parentheses.
fn split_top(s: &str) -> Result<Vec<&str>, QueryError> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0usize, 0usize);
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| invalid("select: unbalanced parentheses"))?;
            }
            ',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(invalid("select: unbalanced parentheses"));
    }
    out.push(&s[start..]);
    Ok(out)
}

/// Parses a `select=` value.
pub fn parse_select(s: &str) -> Result<Vec<Item>, QueryError> {
    if s.len() > MAX_SELECT_LEN {
        return Err(invalid("select is too long"));
    }
    let mut embeds = 0;
    let items = parse_items(s, 0, &mut embeds)?;
    let has_agg = items.iter().any(|i| matches!(i, Item::Aggregate { .. }));
    if has_agg
        && items
            .iter()
            .any(|i| matches!(i, Item::Star | Item::Embed { .. }))
    {
        return Err(invalid(
            "select: aggregates can be combined with plain columns only (they become the groups)",
        ));
    }
    Ok(items)
}

fn parse_items(s: &str, depth: usize, embeds: &mut usize) -> Result<Vec<Item>, QueryError> {
    let mut items = Vec::new();
    for part in split_top(s)? {
        let part = part.trim();
        if part.is_empty() {
            return Err(invalid("select: empty item"));
        }
        items.push(parse_item(part, depth, embeds)?);
    }
    if items.len() > MAX_ITEMS {
        return Err(invalid("select: too many items"));
    }
    let mut keys: Vec<&str> = items.iter().filter_map(Item::key).collect();
    keys.sort_unstable();
    if keys.windows(2).any(|w| w[0] == w[1]) {
        return Err(invalid("select: the same key appears twice; use an alias"));
    }
    Ok(items)
}

fn parse_item(part: &str, depth: usize, embeds: &mut usize) -> Result<Item, QueryError> {
    if part == "*" {
        return Ok(Item::Star);
    }
    // `alias:` comes first; a `:` inside the parentheses belongs to an inner item.
    let head_end = part.find('(').unwrap_or(part.len());
    let (alias, rest) = match part[..head_end].split_once(':') {
        Some((a, _)) => (Some(need_name(a, "alias")?), &part[a.len() + 1..]),
        None => (None, part),
    };
    if let Some(open) = rest.find('(') {
        let inner = rest[open + 1..]
            .strip_suffix(')')
            .ok_or_else(|| invalid("select: text after a closing parenthesis"))?;
        let head = &rest[..open];
        if let Some((col, func)) = head.split_once('.') {
            // `column.func()` aggregate.
            let func = AggFunc::parse(func)
                .ok_or_else(|| invalid("select: aggregates are count, sum, avg, min, max"))?;
            if !inner.is_empty() {
                return Err(invalid(
                    "select: an aggregate takes no arguments: column.sum()",
                ));
            }
            if depth > 0 {
                return Err(invalid(
                    "select: aggregates are not allowed inside an embedding",
                ));
            }
            return Ok(Item::Aggregate {
                func,
                column: Some(need_name(col, "column")?),
                alias,
            });
        }
        if head == "count" && inner.is_empty() {
            if depth > 0 {
                return Err(invalid(
                    "select: aggregates are not allowed inside an embedding",
                ));
            }
            return Ok(Item::Aggregate {
                func: AggFunc::Count,
                column: None,
                alias,
            });
        }
        let (relation, hint) = match head.split_once('!') {
            Some((r, h)) => (need_name(r, "relation")?, Some(need_name(h, "constraint")?)),
            None => (need_name(head, "relation")?, None),
        };
        if depth + 1 > MAX_DEPTH {
            return Err(invalid("select: embeddings nest too deep"));
        }
        *embeds += 1;
        if *embeds > MAX_EMBEDS {
            return Err(invalid("select: too many embeddings"));
        }
        let items = parse_items(inner, depth + 1, embeds)?;
        return Ok(Item::Embed {
            relation,
            hint,
            alias,
            items,
        });
    }
    Ok(Item::Column {
        name: need_name(rest, "column")?,
        alias,
    })
}

impl Select {
    pub fn from_query(params: Vec<(String, String)>) -> Result<Self, QueryError> {
        let mut s = Self::default();
        for (k, v) in params {
            if k == "select" {
                if s.columns.is_some() {
                    return Err(invalid("select given twice"));
                }
                s.columns = Some(parse_select(&v)?);
            } else if k == "order" {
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
        if self.limit.is_some()
            || self.offset.is_some()
            || !self.order.is_empty()
            || self.columns.is_some()
        {
            return Err(invalid(
                "update and delete only accept column filters (no select, limit, order, offset)",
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

    fn col(name: &str, alias: Option<&str>) -> Item {
        Item::Column {
            name: name.into(),
            alias: alias.map(Into::into),
        }
    }

    #[test]
    fn select_grammar() {
        let items =
            parse_select("id,t:title,author:users!posts_author_fkey(name,*),comments(id)").unwrap();
        assert_eq!(
            items,
            vec![
                col("id", None),
                col("title", Some("t")),
                Item::Embed {
                    relation: "users".into(),
                    hint: Some("posts_author_fkey".into()),
                    alias: Some("author".into()),
                    items: vec![col("name", None), Item::Star],
                },
                Item::Embed {
                    relation: "comments".into(),
                    hint: None,
                    alias: None,
                    items: vec![col("id", None)],
                },
            ]
        );
        let items = parse_select("category,n:count(),total:amount.sum(),price.avg()").unwrap();
        assert_eq!(
            items[1..],
            [
                Item::Aggregate {
                    func: AggFunc::Count,
                    column: None,
                    alias: Some("n".into())
                },
                Item::Aggregate {
                    func: AggFunc::Sum,
                    column: Some("amount".into()),
                    alias: Some("total".into())
                },
                Item::Aggregate {
                    func: AggFunc::Avg,
                    column: Some("price".into()),
                    alias: None
                },
            ]
        );
        assert_eq!(items[3].key(), Some("avg"));
        let q = Select::from_query(vec![("select".into(), "a,b".into())]).unwrap();
        assert_eq!(q.columns.as_ref().unwrap().len(), 2);
        assert!(q.only_filters().is_err());
        let deep = "a(b(c(d(e))))";
        for bad in [
            "",
            "a,,b",
            "a b",
            "a;b",
            "1a",
            "a.sum",
            "a.median()",
            "a.sum(x)",
            "a(b",
            "a)b(",
            "x:",
            ":x",
            "a!(b)",
            "a(b)c",
            "a,a",
            "x:a,x:b",
            "*,count()",
            "a(count())",
            "a(b.sum())",
            "count(),r(x)",
            deep,
            "\"a\"",
            "a(b)--",
        ] {
            assert!(parse_select(bad).is_err(), "{bad:?}");
        }
        let many = (0..=MAX_ITEMS)
            .map(|i| format!("c{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_select(&many).is_err());
        let embeds = (0..=MAX_EMBEDS)
            .map(|i| format!("r{i}(x)"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_select(&embeds).is_err());
        assert!(parse_select(&"a".repeat(MAX_SELECT_LEN + 1)).is_err());
        assert!(
            Select::from_query(vec![
                ("select".into(), "a".into()),
                ("select".into(), "b".into())
            ])
            .is_err()
        );
    }
}
