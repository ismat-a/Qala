//! Global connection budget: how many connections all projects may use at once.
//!
//! `global_budget = max_connections − reserved − meta − listen_budget − workers`.
//! The permit is carried inside `ScopedTx` and returned on drop.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::DbError;

/// Admission limit from the design: no permit within this time means `503 + Retry-After`.
pub const DEFAULT_WAIT: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
pub struct Budget {
    sem: Arc<Semaphore>,
    wait: Duration,
}

/// The right to use one connection. Returned to the budget on drop.
#[derive(Debug)]
pub struct BudgetPermit {
    _permit: OwnedSemaphorePermit,
}

impl Budget {
    pub fn new(permits: usize) -> Self {
        Self::with_wait(permits, DEFAULT_WAIT)
    }

    pub fn with_wait(permits: usize, wait: Duration) -> Self {
        Self {
            sem: Arc::new(Semaphore::new(permits)),
            wait,
        }
    }

    pub async fn acquire(&self) -> Result<BudgetPermit, DbError> {
        match tokio::time::timeout(self.wait, self.sem.clone().acquire_owned()).await {
            Ok(Ok(permit)) => Ok(BudgetPermit { _permit: permit }),
            // timeout or a closed semaphore (during shutdown)
            Ok(Err(_)) | Err(_) => Err(DbError::Busy),
        }
    }

    /// Number of currently free permits (metric).
    pub fn available(&self) -> usize {
        self.sem.available_permits()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn permit_returns_on_drop_and_busy_after_wait() {
        let b = Budget::with_wait(1, Duration::from_millis(20));
        let p = b.acquire().await.unwrap();
        assert_eq!(b.available(), 0);
        assert!(matches!(b.acquire().await, Err(DbError::Busy)));
        drop(p);
        assert_eq!(b.available(), 1);
        assert!(b.acquire().await.is_ok());
    }
}
