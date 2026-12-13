//! Two-step confirmation for MCP write tools. The first call tries the change without saving it
//! (same RLS, same triggers, the transaction is rolled back) and returns a single-use
//! confirmation id. The id is bound to a digest of the tool + arguments + caller and is valid for
//! 5 minutes. The second call spends the id, applies the change and writes to `qala.mcp_audit`
//! in the same transaction.

use serde_json::{Map, Value};
use uuid::Uuid;

use crate::ctx::{Ctx, RoleState};
use crate::error::DbError;
use crate::pool::TenantPool;
use crate::rest::{self, Select};
use crate::scoped_tx::ScopedTx;

/// The change to apply.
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
    /// Preview: the affected rows (JSON array text), their count and the confirmation id.
    Preview {
        token: Uuid,
        rows: String,
        count: usize,
    },
    /// Applied.
    Applied { rows: String, count: usize },
    /// The confirmation id is missing, spent, expired or for a different change.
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

/// Without `confirm` it previews; with it, it spends the confirmation and applies. `digest`:
/// SHA-256 of the caller, tool and arguments (64 hex); `caller`: readable caller label for the
/// audit log.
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
                // Keep the spent (expired) id deleted.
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
