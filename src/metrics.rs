//! Low-level, infra-facing Prometheus primitives wired at the composition root.
//!
//! Business/HTTP-facing counters and the `/metrics` axum handler live in
//! `http::middleware::metrics`.
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};

use infra_postgres::PoolStats;
use resilience::{CircuitBreakerState, HealthIndicator, RepositoryObserver, ServiceHealth};

static DB_QUERY_DURATION: LazyLock<prometheus::HistogramVec> = LazyLock::new(|| {
    prometheus::register_histogram_vec!(
        "db_query_duration_seconds",
        "Database query execution time in seconds",
        &["operation", "table"],
        vec![
            0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0
        ]
    )
    .unwrap()
});

static DB_POOL_CONNECTIONS: LazyLock<prometheus::GaugeVec> = LazyLock::new(|| {
    prometheus::register_gauge_vec!(
        "db_pool_connections",
        "Number of database pool connections by state (active, idle, max)",
        &["state"]
    )
    .unwrap()
});

static DB_ERRORS: LazyLock<prometheus::CounterVec> = LazyLock::new(|| {
    prometheus::register_counter_vec!(
        "db_errors_total",
        "Total number of database errors",
        &["operation", "error_type"]
    )
    .unwrap()
});

static REDIS_OPERATION_DURATION: LazyLock<prometheus::HistogramVec> = LazyLock::new(|| {
    prometheus::register_histogram_vec!(
        "redis_operation_duration_seconds",
        "Redis operation execution time in seconds",
        &["operation"],
        vec![
            0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0
        ]
    )
    .unwrap()
});

static REDIS_ERRORS: LazyLock<prometheus::CounterVec> = LazyLock::new(|| {
    prometheus::register_counter_vec!(
        "redis_errors_total",
        "Total number of Redis errors",
        &["operation", "error_type"]
    )
    .unwrap()
});

static CIRCUIT_BREAKER_STATE: LazyLock<prometheus::GaugeVec> = LazyLock::new(|| {
    prometheus::register_gauge_vec!(
        "circuit_breaker_state",
        "Circuit breaker state (0=closed, 1=open, 2=half-open)",
        &["service"]
    )
    .unwrap()
});

pub fn update_db_pool_stats(PoolStats { active, idle, max }: PoolStats) {
    DB_POOL_CONNECTIONS
        .with_label_values(&["active"])
        .set(active as f64);
    DB_POOL_CONNECTIONS
        .with_label_values(&["idle"])
        .set(idle as f64);
    DB_POOL_CONNECTIONS
        .with_label_values(&["max"])
        .set(max as f64);
}

pub fn update_circuit_breaker_state(service: &str, state: CircuitBreakerState) {
    let value = match state {
        CircuitBreakerState::Closed => 0.0,
        CircuitBreakerState::Open => 1.0,
        CircuitBreakerState::HalfOpen => 2.0,
    };
    CIRCUIT_BREAKER_STATE
        .with_label_values(&[service])
        .set(value);
}

struct PrometheusObserver;

impl RepositoryObserver for PrometheusObserver {
    fn on_db_query(&self, op: &str, table: &str, duration_secs: f64, success: bool) {
        DB_QUERY_DURATION
            .with_label_values(&[op, table])
            .observe(duration_secs);
        if !success {
            DB_ERRORS.with_label_values(&[op, "query_failed"]).inc();
        }
    }

    fn on_redis_op(&self, op: &str, duration_secs: f64, success: bool) {
        REDIS_OPERATION_DURATION
            .with_label_values(&[op])
            .observe(duration_secs);
        if !success {
            REDIS_ERRORS
                .with_label_values(&[op, "operation_failed"])
                .inc();
        }
    }
}

pub fn prometheus_observer() -> Option<Arc<dyn RepositoryObserver>> {
    Some(Arc::new(PrometheusObserver))
}

/// Wraps a `HealthIndicator` so Prometheus pool and circuit-breaker gauges are
/// refreshed during `/healthz` without coupling adapters to Prometheus.
pub struct ObservedHealthIndicator<I, F> {
    inner: Arc<I>,
    before_check: F,
}

impl<I, F> ObservedHealthIndicator<I, F>
where
    I: HealthIndicator,
    F: Fn() + Send + Sync,
{
    pub fn new(inner: Arc<I>, before_check: F) -> Self {
        Self {
            inner,
            before_check,
        }
    }
}

impl<I, F> HealthIndicator for ObservedHealthIndicator<I, F>
where
    I: HealthIndicator + 'static,
    F: Fn() + Send + Sync + 'static,
{
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn is_critical(&self) -> bool {
        self.inner.is_critical()
    }

    fn check(&self) -> Pin<Box<dyn Future<Output = ServiceHealth> + Send + '_>> {
        Box::pin(async move {
            (self.before_check)();
            self.inner.check().await
        })
    }
}
