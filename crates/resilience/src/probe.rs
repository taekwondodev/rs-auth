use std::future::Future;
use std::time::{Duration, Instant};

use crate::circuit_breaker::CircuitBreaker;
use crate::health::{HealthStatus, ServiceHealth};

/// Probe failure rendered to its message or timeout; keeps health probes on
/// static dispatch while accepting every backend error type through `?`.
pub(crate) enum ProbeError {
    Failed(String),
    Timeout,
}

impl<E: std::error::Error> From<E> for ProbeError {
    fn from(e: E) -> Self {
        Self::Failed(e.to_string())
    }
}

pub(crate) const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Runs `probe` inside `breaker` with a per-attempt `timeout`, so a hung
/// backend counts as a circuit-breaker failure rather than dropping silently.
pub(crate) async fn timed_breaker_check<F, Fut>(
    label: &str,
    timeout: Duration,
    breaker: &CircuitBreaker,
    probe: F,
) -> ServiceHealth
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), ProbeError>>,
{
    let start = Instant::now();
    let result: Result<(), ProbeError> = breaker
        .call(|| async move {
            match tokio::time::timeout(timeout, probe()).await {
                Ok(inner) => inner,
                Err(_) => Err(ProbeError::Timeout),
            }
        })
        .await;
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    match result {
        Ok(()) => ServiceHealth {
            status: HealthStatus::Healthy,
            message: format!("{label} connection successful").into(),
            response_time_ms: Some(elapsed_ms),
        },
        Err(ProbeError::Timeout) => ServiceHealth {
            status: HealthStatus::Unhealthy,
            message: format!("{label} connection timeout").into(),
            response_time_ms: None,
        },
        Err(ProbeError::Failed(msg)) => ServiceHealth {
            status: HealthStatus::Unhealthy,
            message: format!("{label} error: {msg}").into(),
            response_time_ms: Some(elapsed_ms),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit_breaker::{CircuitBreakerConfig, CircuitBreakerState};

    fn breaker(threshold: u32) -> CircuitBreaker {
        CircuitBreaker::new(
            "database",
            CircuitBreakerConfig {
                failure_threshold: threshold,
                backoff_initial_secs: 10,
                backoff_max_secs: 60,
            },
        )
    }

    #[tokio::test]
    async fn timed_breaker_check_maps_success_error_and_timeout_and_trips_on_timeout() {
        let cb = breaker(2);

        let ok = timed_breaker_check("Database", CHECK_TIMEOUT, &cb, || async { Ok(()) }).await;
        assert_eq!(ok.status, HealthStatus::Healthy);
        assert_eq!(&*ok.message, "Database connection successful");

        let err = timed_breaker_check("Database", CHECK_TIMEOUT, &cb, || async {
            Err(ProbeError::Failed("refused".into()))
        })
        .await;
        assert_eq!(err.status, HealthStatus::Unhealthy);
        assert_eq!(&*err.message, "Database error: refused");

        let timeout = timed_breaker_check("Database", Duration::from_millis(1), &cb, || async {
            std::future::pending::<Result<(), ProbeError>>().await
        })
        .await;
        assert_eq!(timeout.status, HealthStatus::Unhealthy);
        assert_eq!(&*timeout.message, "Database connection timeout");
        assert_eq!(timeout.response_time_ms, None);
        assert_eq!(cb.state(), CircuitBreakerState::Open);

        let open = timed_breaker_check("Database", CHECK_TIMEOUT, &cb, || async { Ok(()) }).await;
        assert_eq!(open.status, HealthStatus::Unhealthy);
        assert_eq!(
            &*open.message,
            "Database error: service 'database' is temporarily unavailable"
        );
    }
}
