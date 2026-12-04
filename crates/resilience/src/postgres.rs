use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use deadpool_postgres::Pool;

use crate::circuit_breaker::{CircuitBreaker, CircuitBreakerState, CircuitOpen};
use crate::health::ServiceHealth;
use crate::observer::RepositoryObserver;
use crate::probe::{CHECK_TIMEOUT, ProbeError, timed_breaker_check};

/// Runs Postgres work under a circuit breaker and reports timing and outcome
/// to an optional observer.
pub struct BaseRepository {
    db: Pool,
    circuit_breaker: Arc<CircuitBreaker>,
    observer: Option<Arc<dyn RepositoryObserver>>,
}

impl BaseRepository {
    pub fn new(
        db: Pool,
        circuit_breaker: Arc<CircuitBreaker>,
        observer: Option<Arc<dyn RepositoryObserver>>,
    ) -> Self {
        Self {
            db,
            circuit_breaker,
            observer,
        }
    }

    pub fn pool(&self) -> &Pool {
        &self.db
    }

    pub fn breaker_state(&self) -> CircuitBreakerState {
        self.circuit_breaker.state()
    }

    /// Hands the pool to `operation` by value so no borrow crosses an await.
    pub async fn execute_with_circuit_breaker<F, Fut, T, E>(
        &self,
        op: &str,
        table: &str,
        operation: F,
    ) -> Result<T, E>
    where
        F: FnOnce(Pool) -> Fut + Send,
        Fut: Future<Output = Result<T, E>> + Send,
        T: Send,
        E: From<CircuitOpen>,
    {
        let start = Instant::now();
        let result = self
            .circuit_breaker
            .call(|| operation(self.db.clone()))
            .await;
        self.observe(op, table, start, result.is_ok());
        result
    }

    /// Acquires a pooled connection and passes it to `operation` by value;
    /// the closure opens its own transaction and must `commit()` explicitly
    /// (dropping it rolls back). Passing `&Transaction` into an inline async
    /// closure is not expressible because its returned future cannot be
    /// higher-ranked over the borrow lifetime while capturing surrounding state.
    pub async fn with_transaction<F, Fut, T, E>(
        &self,
        op: &str,
        table: &str,
        operation: F,
    ) -> Result<T, E>
    where
        F: FnOnce(deadpool_postgres::Object) -> Fut + Send,
        Fut: Future<Output = Result<T, E>> + Send,
        T: Send,
        E: From<CircuitOpen> + From<deadpool_postgres::PoolError>,
    {
        let start = Instant::now();
        let result = self
            .circuit_breaker
            .call(|| async {
                let client = self.db.get().await?;
                operation(client).await
            })
            .await;
        self.observe(op, table, start, result.is_ok());
        result
    }

    /// Probes with `SELECT 1` through the circuit breaker.
    pub async fn check_health(&self) -> ServiceHealth {
        timed_breaker_check("Database", CHECK_TIMEOUT, &self.circuit_breaker, || async {
            let client = self.db.get().await?;
            client.query_one("SELECT 1", &[]).await?;
            Ok::<(), ProbeError>(())
        })
        .await
    }

    fn observe(&self, op: &str, table: &str, start: Instant, success: bool) {
        if let Some(obs) = &self.observer {
            obs.on_db_query(op, table, start.elapsed().as_secs_f64(), success);
        }
    }
}
