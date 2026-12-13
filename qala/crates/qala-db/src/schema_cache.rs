//! Veri API'sine açık tablolar. Kural (fail-closed): `public` şemasında, sıradan veya
//! partition'lı tablo, `ENABLE` **ve** `FORCE ROW LEVEL SECURITY`. Erişimi bundan sonra
//! rolün grant'leri ve politikalar belirler; grant yoksa PostgreSQL 42501 → 403 döner.
//!
//! shortcut: önbellek yok, her istekte bir katalog sorgusu; tasarımdaki event trigger +
//! `qala.schema_version` sayacı yük ölçülünce eklenir.
//!
//! İzin listesi: `qala.exposed_tables` boş değilse yalnızca listedeki tablolar açıktır (RLS şartı
//! yine geçerli). Liste boşsa veya proje henüz o migration'ı almamışsa kural değişmez.
//! Denetim ile sorgu arasında tabloya kilit alınmaz: aynı anda çalışan bir RLS değişikliği (DDL)
//! o tek isteği yeni kurallarla çalıştırabilir.

use qala_types::Ident;

use crate::error::DbError;
use crate::scoped_tx::ScopedTx;

/// Açık tablo ve kolonları; adlar katalogdan geldiği için SQL'e `Ident` olarak yazılabilir.
#[derive(Debug, Clone)]
pub struct Table {
    name: Ident,
    columns: Vec<Ident>,
}

impl Table {
    pub fn name(&self) -> &Ident {
        &self.name
    }

    /// İstemcinin verdiği kolon adı tabloda yoksa `None`.
    pub fn column(&self, name: &str) -> Option<&Ident> {
        self.columns.iter().find(|c| c.name() == name)
    }
}

/// `name` açık bir tablo değilse `TableNotFound` (var olup açık olmayanla aynı yanıt).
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
    let ident = |s: &str| Ident::from_catalog(s).map_err(|_| DbError::Inconsistent("katalog adı"));
    Ok(Table {
        name: ident(&name)?,
        columns: columns.iter().map(|c| ident(c)).collect::<Result<_, _>>()?,
    })
}
