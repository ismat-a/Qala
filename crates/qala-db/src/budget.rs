//! Global bağlantı bütçesi: tüm projelerin aynı anda kullanabileceği bağlantı sayısı.
//!
//! `global_budget = max_connections − ayrılmış − meta − listen_budget − işçiler`.
//! İzin `ScopedTx` içinde taşınır, drop edilince geri döner.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::DbError;

/// Tasarımdaki kabul sınırı: izin bu süre içinde alınamazsa `503 + Retry-After`.
pub const DEFAULT_WAIT: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
pub struct Budget {
    sem: Arc<Semaphore>,
    wait: Duration,
}

/// Bir bağlantı kullanım hakkı. Drop edilince bütçeye döner.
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
            // zaman aşımı veya kapatılmış semafor (kapanış sırasında)
            Ok(Err(_)) | Err(_) => Err(DbError::Busy),
        }
    }

    /// Şu an boşta olan izin sayısı (metrik).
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
