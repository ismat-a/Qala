//! MCP yazma araçlarının iki adımlı onayı. İlk çağrı değişikliği kaydetmeden dener (aynı RLS,
//! aynı tetikleyiciler, transaction geri alınır) ve tek kullanımlık onay kimliği döner. Kimlik
//! araç + argümanlar + çağıranın özetine bağlıdır; 5 dakika geçerlidir. İkinci çağrı kimliği
//! harcar, değişikliği uygular ve `qala.mcp_audit`'e aynı transaction'da yazar.

use serde_json::{Map, Value};
use uuid::Uuid;

use crate::ctx::{Ctx, RoleState};
use crate::error::DbError;
use crate::pool::TenantPool;
use crate::rest::{self, Select};
use crate::scoped_tx::ScopedTx;

/// Uygulanacak değişiklik.
#[derive(Debug)]
pub enum Change {
    Insert(Vec<Map<String, Value>>),
    Update { q: Select, set: Map<String, Value> },
    Delete(Select),
}

impl Change {
    fn tool(&self) -> &'static str {
        match self {
            Change::Insert(_) => "insert_rows",
            Change::Update { .. } => "update_rows",
            Change::Delete(_) => "delete_rows",
        }
    }
}

#[derive(Debug)]
pub enum Outcome {
    /// Önizleme: etkilenecek satırlar (JSON dizi metni), sayısı ve onay kimliği.
    Preview {
        token: Uuid,
        rows: String,
        count: usize,
    },
    /// Uygulandı.
    Applied { rows: String, count: usize },
    /// Onay kimliği yok, harcanmış, süresi dolmuş ya da başka bir değişiklik için.
    BadToken,
}

async fn run(tx: &mut ScopedTx, table: &str, change: &Change) -> Result<(String, usize), DbError> {
    let rows = match change {
        Change::Insert(rows) => {
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                out.push(rest::insert_in(tx, table, r).await?);
            }
            format!("[{}]", out.join(","))
        }
        Change::Update { q, set } => rest::update_in(tx, table, q, set).await?,
        Change::Delete(q) => rest::delete_in(tx, table, q).await?,
    };
    let count = serde_json::from_str::<Vec<Value>>(&rows)
        .map(|v| v.len())
        .unwrap_or(0);
    Ok((rows, count))
}

/// `confirm` yoksa önizler, varsa onayı harcayıp uygular. `digest`: çağıran, araç ve
/// argümanların SHA-256 özeti (64 hex); `caller`: kayıt için okunur çağıran etiketi.
pub async fn write<S: RoleState>(
    pool: &TenantPool,
    ctx: &Ctx<S>,
    table: &str,
    change: &Change,
    digest: &str,
    caller: &str,
    confirm: Option<Uuid>,
) -> Result<Outcome, DbError> {
    let mut tx = pool.begin(ctx).await?;
    match confirm {
        None => {
            let (rows, count) = run(&mut tx, table, change).await?;
            tx.rollback().await?;
            let mut tx = pool.begin(ctx).await?;
            let token: Uuid = sqlx::query_scalar("SELECT qala.mcp_confirm_issue($1)")
                .bind(digest)
                .fetch_one(tx.conn())
                .await?;
            tx.commit().await?;
            Ok(Outcome::Preview { token, rows, count })
        }
        Some(token) => {
            let ok: bool = sqlx::query_scalar("SELECT qala.mcp_confirm_use($1, $2)")
                .bind(token)
                .bind(digest)
                .fetch_one(tx.conn())
                .await?;
            if !ok {
                // Harcanan (süresi dolmuş) kimlik silinmiş kalsın.
                tx.commit().await?;
                return Ok(Outcome::BadToken);
            }
            let (rows, count) = run(&mut tx, table, change).await?;
            sqlx::query("SELECT qala.mcp_audit_log($1, $2, $3, $4)")
                .bind(change.tool())
                .bind(table)
                .bind(caller)
                .bind(i32::try_from(count).unwrap_or(i32::MAX))
                .execute(tx.conn())
                .await?;
            tx.commit().await?;
            Ok(Outcome::Applied { rows, count })
        }
    }
}
