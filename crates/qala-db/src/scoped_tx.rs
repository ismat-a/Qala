//! A transaction with its role and claims already set.

use sqlx::{PgConnection, Postgres, Transaction};

use crate::budget::BudgetPermit;
use crate::error::DbError;

/// Only produced by [`crate::TenantPool::begin`]. If dropped without a commit it rolls back
/// and the budget permit is returned.
#[derive(Debug)]
pub struct ScopedTx {
    tx: Transaction<'static, Postgres>,
    _permit: BudgetPermit,
}

impl ScopedTx {
    pub(crate) fn new(tx: Transaction<'static, Postgres>, permit: BudgetPermit) -> Self {
        Self {
            tx,
            _permit: permit,
        }
    }

    /// The connection queries run on. User input enters only as a bound parameter or an
    /// `Ident`. Session settings (`role`, `search_path`, `request.*`) must not be changed;
    /// if they are, the connection is closed when it returns to the pool.
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    pub async fn commit(self) -> Result<(), DbError> {
        Ok(self.tx.commit().await?)
    }

    pub async fn rollback(self) -> Result<(), DbError> {
        Ok(self.tx.rollback().await?)
    }
}
