//! Rolü ve claim'leri ayarlanmış transaction.

use sqlx::{PgConnection, Postgres, Transaction};

use crate::budget::BudgetPermit;
use crate::error::DbError;

/// Yalnızca [`crate::TenantPool::begin`] üretir. Commit edilmeden düşürülürse rollback yapar
/// ve bütçe izni geri döner.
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

    /// Sorguların çalıştığı bağlantı. Kullanıcı girdisi buraya yalnızca bağlı parametre veya
    /// `Ident` olarak girer. Oturum ayarları (`role`, `search_path`, `request.*`) değiştirilmez;
    /// değişirse bağlantı havuza dönerken kapatılır.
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
