//! Project-agnostic resilience helpers: a circuit breaker, observed
//! Postgres/Redis call wrappers, and concurrent health-check aggregation.
//!
//! Has zero workspace dependencies so it can be extracted into its own
//! repository once a second project needs it.

mod circuit_breaker;
mod health;
mod observer;

#[cfg(any(feature = "postgres", feature = "redis"))]
mod probe;

#[cfg(feature = "postgres")]
mod postgres;

#[cfg(feature = "redis")]
mod redis;

pub use circuit_breaker::{CircuitBreaker, CircuitBreakerConfig, CircuitBreakerState, CircuitOpen};
pub use health::{HealthIndicator, HealthReport, HealthStatus, ServiceHealth, check_all};
pub use observer::RepositoryObserver;

#[cfg(feature = "postgres")]
pub use postgres::BaseRepository;

#[cfg(feature = "redis")]
pub use redis::BaseRedisRepository;
