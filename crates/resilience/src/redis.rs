use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use redis::AsyncCommands;
use redis::aio::ConnectionManager;

use crate::circuit_breaker::{CircuitBreaker, CircuitBreakerState, CircuitOpen};
use crate::health::ServiceHealth;
use crate::observer::RepositoryObserver;
use crate::probe::{CHECK_TIMEOUT, ProbeError, timed_breaker_check};

/// Runs Redis work under a circuit breaker and reports timing and outcome to
/// an optional observer.
pub struct BaseRedisRepository {
    connection_manager: ConnectionManager,
    circuit_breaker: Arc<CircuitBreaker>,
    observer: Option<Arc<dyn RepositoryObserver>>,
}

impl BaseRedisRepository {
    pub fn new(
        connection_manager: ConnectionManager,
        circuit_breaker: Arc<CircuitBreaker>,
        observer: Option<Arc<dyn RepositoryObserver>>,
    ) -> Self {
        Self {
            connection_manager,
            circuit_breaker,
            observer,
        }
    }

    pub fn breaker_state(&self) -> CircuitBreakerState {
        self.circuit_breaker.state()
    }

    pub async fn execute_with_circuit_breaker<F, Fut, T, E>(
        &self,
        op: &str,
        operation: F,
    ) -> Result<T, E>
    where
        F: FnOnce(ConnectionManager) -> Fut + Send,
        Fut: Future<Output = Result<T, E>> + Send,
        T: Send,
        E: From<CircuitOpen>,
    {
        let start = Instant::now();
        let result = self
            .circuit_breaker
            .call(|| operation(self.connection_manager.clone()))
            .await;
        if let Some(obs) = &self.observer {
            obs.on_redis_op(op, start.elapsed().as_secs_f64(), result.is_ok());
        }
        result
    }

    /// Probes with `PING` through the circuit breaker.
    pub async fn check_health(&self) -> ServiceHealth {
        timed_breaker_check("Redis", CHECK_TIMEOUT, &self.circuit_breaker, || async {
            let mut conn = self.connection_manager.clone();
            let _: String = conn.ping().await?;
            Ok::<(), ProbeError>(())
        })
        .await
    }
}
