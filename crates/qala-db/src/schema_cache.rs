//! Tables exposed by the Data API. Rule (fail-closed): an ordinary or partitioned table in the
//! `public` schema with `ENABLE` **and** `FORCE ROW LEVEL SECURITY`. Beyond that, access is
//! decided by the role's grants and policies; without a grant PostgreSQL returns 42501 → 403.
//!
//! shortcut: no cache, one catalog query per request; the event trigger + `qala.schema_version`
//! counter from the design is added once load is measured.
//!
//! Allowlist: if `qala.exposed_tables` is not empty, only the listed tables are exposed (the RLS
//! requirement still applies). If the list is empty or the project has not run that migration
//! yet, the rule is unchanged. No lock is taken on the table between the check and the query: a
//! concurrent RLS change (DDL) may run that one request under the new rules.

use qala_types::Ident;

use crate::error::DbError;
use crate::scoped_tx::ScopedTx;

/// An exposed table and its columns; names come from the catalog, so they can go into SQL as
/// `Ident`.
#[derive(Debug, Clone)]
pub struct Table {
    name: Ident,
    columns: Vec<Ident>,
}

impl Table {
    pub fn name(&self) -> &Ident {
        &self.name
    }

    /// `None` if the column name given by the client is not in the table.
    pub fn column(&self, name: &str) -> Option<&Ident> {
        self.columns.iter().find(|c| c.name() == name)
    }
}

/// `TableNotFound` if `name` is not an exposed table (same answer as an existing, unexposed one).
pub async fn exposed_table(tx: &mut ScopedTx, name: &str) -> Result<Table, DbError> {
    let has_list: bool =
        sqlx::query_scalar("SELECT to_regclass('qala.exposed_tables') IS NOT NULL")
            .fetch_one(tx.conn())
            .await?;
    let allowlist = if has_list {
        " AND (NOT EXISTS (SELECT 1 FROM qala.exposed_tables)
               OR EXISTS (SELECT 1 FROM qala.exposed_tables e WHERE e.table_name = c.relname))"
    } else {
        ""
    };
    let sql = format!(
        "SELECT c.relname::text, array_agg(a.attname::text ORDER BY a.attnum)
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
         WHERE n.nspname = 'public' AND c.relname = $1 AND c.relkind IN ('r', 'p')
           AND c.relrowsecurity AND c.relforcerowsecurity{allowlist}
         GROUP BY c.relname"
    );
    let row: Option<(String, Vec<String>)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(name)
        .fetch_optional(tx.conn())
        .await?;
    let (name, columns) = row.ok_or(DbError::TableNotFound)?;
    let ident = |s: &str| Ident::from_catalog(s).map_err(|_| DbError::Inconsistent("catalog name"));
    Ok(Table {
        name: ident(&name)?,
        columns: columns.iter().map(|c| ident(c)).collect::<Result<_, _>>()?,
    })
}

/// Exposed tables on which the context's role has at least one privilege, as JSON array text:
/// `[{"name", "columns": [{"name", "type", "nullable"}], "privileges": ["select", …]}]`.
/// With `only`, just that table. Tables without a privilege are not listed (no schema leak).
pub async fn describe(tx: &mut ScopedTx, only: Option<&str>) -> Result<String, DbError> {
    let has_list: bool =
        sqlx::query_scalar("SELECT to_regclass('qala.exposed_tables') IS NOT NULL")
            .fetch_one(tx.conn())
            .await?;
    let allowlist = if has_list {
        " AND (NOT EXISTS (SELECT 1 FROM qala.exposed_tables)
               OR EXISTS (SELECT 1 FROM qala.exposed_tables e WHERE e.table_name = c.relname))"
    } else {
        ""
    };
    let sql = format!(
        "SELECT coalesce(json_agg(t ORDER BY t.name), '[]')::text FROM (
           SELECT c.relname::text AS name,
                  (SELECT json_agg(json_build_object(
                              'name', a.attname,
                              'type', pg_catalog.format_type(a.atttypid, a.atttypmod),
                              'nullable', NOT a.attnotnull) ORDER BY a.attnum)
                   FROM pg_catalog.pg_attribute a
                   WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped) AS columns,
                  array_remove(ARRAY[
                      CASE WHEN has_table_privilege(c.oid, 'SELECT') THEN 'select' END,
                      CASE WHEN has_table_privilege(c.oid, 'INSERT') THEN 'insert' END,
                      CASE WHEN has_table_privilege(c.oid, 'UPDATE') THEN 'update' END,
                      CASE WHEN has_table_privilege(c.oid, 'DELETE') THEN 'delete' END], NULL)
                    AS privileges
           FROM pg_catalog.pg_class c
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
             AND c.relrowsecurity AND c.relforcerowsecurity{allowlist}
             AND ($1::text IS NULL OR c.relname = $1)
             AND has_table_privilege(c.oid, 'SELECT, INSERT, UPDATE, DELETE')
         ) t"
    );
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(only)
        .fetch_one(tx.conn())
        .await?)
}
