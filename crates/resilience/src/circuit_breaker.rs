use std::collections::hash_map::RandomState;
use std::fmt;
use std::future::Future;
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Externally observable breaker state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitBreakerState {
    Closed,
    Open,
}

#[derive(Debug, Clone, Copy)]
pub struct CircuitBreakerConfig {
    /// Consecutive failures that open the breaker; must be at least 1.
    pub failure_threshold: u32,
    /// Initial open period in seconds, equal-jittered to `[n/2, n]`; must be at least 1.
    pub backoff_initial_secs: u64,
    /// Upper bound of the exponential open period in seconds; must be `>= backoff_initial_secs`.
    pub backoff_max_secs: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            backoff_initial_secs: 10,
            backoff_max_secs: 60,
        }
    }
}

/// Returned instead of running the call while the breaker is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitOpen {
    service: Arc<str>,
}

impl CircuitOpen {
    pub fn service(&self) -> &str {
        &self.service
    }
}

impl fmt::Display for CircuitOpen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "service '{}' is temporarily unavailable", self.service)
    }
}

impl std::error::Error for CircuitOpen {}

enum Clock {
    System,
    #[cfg(test)]
    Manual(Arc<Mutex<Instant>>),
}

impl Clock {
    fn now(&self) -> Instant {
        match self {
            Self::System => Instant::now(),
            #[cfg(test)]
            Self::Manual(clock) => *clock.lock().unwrap_or_else(PoisonError::into_inner),
        }
    }
}

enum State {
    Closed {
        consecutive_failures: u32,
        generation: u64,
    },
    Open {
        opened_until: Instant,
        open_attempts: u32,
        generation: u64,
    },
    HalfOpen {
        probe_in_flight: bool,
        open_attempts: u32,
        generation: u64,
    },
}

enum FailureEffect {
    Opened,
    Recorded,
    Ignored,
}

/// Opens after `failure_threshold` consecutive failures, rejects calls for a
/// jittered exponential backoff, then admits a single probe call (half-open)
/// while rejecting concurrent traffic until that probe settles.
pub struct CircuitBreaker {
    name: Arc<str>,
    config: CircuitBreakerConfig,
    state: Mutex<State>,
    clock: Clock,
}

impl CircuitBreaker {
    /// # Panics
    ///
    /// When `failure_threshold` or `backoff_initial_secs` is 0, or when
    /// `backoff_max_secs < backoff_initial_secs`.
    pub fn new(name: &str, config: CircuitBreakerConfig) -> Self {
        Self::build(name, config, Clock::System)
    }

    #[cfg(test)]
    fn with_clock(name: &str, config: CircuitBreakerConfig, clock: Arc<Mutex<Instant>>) -> Self {
        Self::build(name, config, Clock::Manual(clock))
    }

    fn build(name: &str, config: CircuitBreakerConfig, clock: Clock) -> Self {
        assert!(
            config.failure_threshold >= 1,
            "failure_threshold must be >= 1"
        );
        assert!(
            config.backoff_initial_secs >= 1,
            "backoff_initial_secs must be >= 1"
        );
        assert!(
            config.backoff_max_secs >= config.backoff_initial_secs,
            "backoff_max_secs ({}) must be >= backoff_initial_secs ({})",
            config.backoff_max_secs,
            config.backoff_initial_secs
        );
        let name: Arc<str> = name.into();
        tracing::debug!(circuit_breaker = %name, "State: CLOSED");
        Self {
            name,
            config,
            state: Mutex::new(State::Closed {
                consecutive_failures: 0,
                generation: 0,
            }),
            clock,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Runs `f` and treats every `Err` as a failure, or returns [`CircuitOpen`]
    /// without invoking `f` while the breaker is open or probing.
    pub async fn call<F, Fut, T, E>(&self, f: F) -> Result<T, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
        E: From<CircuitOpen>,
    {
        self.call_with(|_| true, f).await
    }

    /// Runs `f` and counts `Err(e)` as a breaker failure only when
    /// `is_failure(&e)` returns `true`. Non-failure errors (such as client
    /// constraint conflicts) are treated as healthy backend responses.
    pub async fn call_with<P, F, Fut, T, E>(&self, is_failure: P, f: F) -> Result<T, E>
    where
        P: FnOnce(&E) -> bool,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
        E: From<CircuitOpen>,
    {
        let mut guard = self.try_acquire().map_err(E::from)?;
        match f().await {
            Ok(value) => {
                guard.record_success();
                Ok(value)
            }
            Err(error) => {
                if is_failure(&error) {
                    guard.record_failure();
                } else {
                    guard.record_success();
                }
                Err(error)
            }
        }
    }

    /// Pure read-only snapshot of breaker state with no state mutations or logs.
    pub fn state(&self) -> CircuitBreakerState {
        let now = self.clock.now();
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match *state {
            State::Closed { .. } => CircuitBreakerState::Closed,
            State::Open { opened_until, .. } => {
                if now < opened_until {
                    CircuitBreakerState::Open
                } else {
                    CircuitBreakerState::Closed
                }
            }
            State::HalfOpen {
                probe_in_flight, ..
            } => {
                if probe_in_flight {
                    CircuitBreakerState::Open
                } else {
                    CircuitBreakerState::Closed
                }
            }
        }
    }

    fn try_acquire(&self) -> Result<CallGuard<'_>, CircuitOpen> {
        let now = self.clock.now();
        let mut transitioned_half_open = false;
        let permitted = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match *state {
                State::Closed { generation, .. } => Some((false, generation)),
                State::Open {
                    opened_until,
                    open_attempts,
                    generation,
                } => {
                    if now >= opened_until {
                        *state = State::HalfOpen {
                            probe_in_flight: true,
                            open_attempts,
                            generation,
                        };
                        transitioned_half_open = true;
                        Some((true, generation))
                    } else {
                        None
                    }
                }
                State::HalfOpen {
                    ref mut probe_in_flight,
                    generation,
                    ..
                } => {
                    if *probe_in_flight {
                        None
                    } else {
                        *probe_in_flight = true;
                        Some((true, generation))
                    }
                }
            }
        };

        if transitioned_half_open {
            tracing::warn!(circuit_breaker = %self.name, "State: HALF-OPEN — probing");
        }

        match permitted {
            Some((is_probe, generation)) => Ok(CallGuard {
                breaker: self,
                is_probe,
                generation,
                settled: false,
            }),
            None => {
                tracing::debug!(circuit_breaker = %self.name, "call rejected");
                Err(CircuitOpen {
                    service: Arc::clone(&self.name),
                })
            }
        }
    }

    fn record_success(&self, is_probe: bool, call_generation: u64) {
        let closed = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match *state {
                State::Closed {
                    ref mut consecutive_failures,
                    generation,
                } if generation == call_generation => {
                    *consecutive_failures = 0;
                    false
                }
                State::HalfOpen { generation, .. } if is_probe && generation == call_generation => {
                    *state = State::Closed {
                        consecutive_failures: 0,
                        generation: generation.wrapping_add(1),
                    };
                    true
                }
                State::Closed { .. } | State::Open { .. } | State::HalfOpen { .. } => false,
            }
        };
        if closed {
            tracing::debug!(circuit_breaker = %self.name, "State: CLOSED");
        }
    }

    fn record_failure(&self, is_probe: bool, call_generation: u64) {
        let now = self.clock.now();
        let effect = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match *state {
                State::Closed {
                    ref mut consecutive_failures,
                    generation,
                } if generation == call_generation => {
                    *consecutive_failures = consecutive_failures.saturating_add(1);
                    if *consecutive_failures >= self.config.failure_threshold {
                        let delay = self.backoff_delay(0, now);
                        *state = State::Open {
                            opened_until: now + delay,
                            open_attempts: 1,
                            generation,
                        };
                        FailureEffect::Opened
                    } else {
                        FailureEffect::Recorded
                    }
                }
                State::HalfOpen {
                    open_attempts,
                    generation,
                    ..
                } if is_probe && generation == call_generation => {
                    let delay = self.backoff_delay(open_attempts, now);
                    *state = State::Open {
                        opened_until: now + delay,
                        open_attempts: open_attempts.saturating_add(1),
                        generation,
                    };
                    FailureEffect::Opened
                }
                State::Closed { .. } | State::Open { .. } | State::HalfOpen { .. } => {
                    FailureEffect::Ignored
                }
            }
        };
        match effect {
            FailureEffect::Opened => {
                tracing::error!(circuit_breaker = %self.name, "State: OPEN — rejecting requests");
            }
            FailureEffect::Recorded => {
                tracing::warn!(circuit_breaker = %self.name, "Failure recorded");
            }
            FailureEffect::Ignored => {}
        }
    }

    fn release_probe(&self, call_generation: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let State::HalfOpen {
            ref mut probe_in_flight,
            generation,
            ..
        } = *state
            && generation == call_generation
        {
            *probe_in_flight = false;
        }
    }

    fn backoff_delay(&self, attempt: u32, now: Instant) -> Duration {
        let initial_ms = self.config.backoff_initial_secs.saturating_mul(1_000);
        let max_ms = self
            .config
            .backoff_max_secs
            .saturating_mul(1_000)
            .max(initial_ms);
        let cap_ms = initial_ms
            .saturating_mul(1_u64 << attempt.min(30))
            .min(max_ms);
        let half_ms = cap_ms / 2;
        let span = cap_ms - half_ms;
        let jitter = if span == 0 {
            0
        } else {
            RandomState::new().hash_one((attempt, now)) % (span + 1)
        };
        Duration::from_millis(half_ms + jitter)
    }
}

struct CallGuard<'a> {
    breaker: &'a CircuitBreaker,
    is_probe: bool,
    generation: u64,
    settled: bool,
}

impl CallGuard<'_> {
    fn record_success(&mut self) {
        self.settled = true;
        self.breaker.record_success(self.is_probe, self.generation);
    }

    fn record_failure(&mut self) {
        self.settled = true;
        self.breaker.record_failure(self.is_probe, self.generation);
    }
}

impl Drop for CallGuard<'_> {
    fn drop(&mut self) {
        if !self.settled && self.is_probe {
            self.breaker.release_probe(self.generation);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use tokio::sync::Notify;

    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    enum TestError {
        Backend,
        Client,
        Open(String),
    }

    impl From<CircuitOpen> for TestError {
        fn from(e: CircuitOpen) -> Self {
            Self::Open(e.to_string())
        }
    }

    struct TestHarness {
        cb: Arc<CircuitBreaker>,
        clock: Arc<Mutex<Instant>>,
    }

    impl TestHarness {
        fn new(threshold: u32, initial_secs: u64, max_secs: u64) -> Self {
            let clock = Arc::new(Mutex::new(Instant::now()));
            let cb = Arc::new(CircuitBreaker::with_clock(
                "db",
                CircuitBreakerConfig {
                    failure_threshold: threshold,
                    backoff_initial_secs: initial_secs,
                    backoff_max_secs: max_secs,
                },
                Arc::clone(&clock),
            ));
            Self { cb, clock }
        }

        fn advance(&self, delta: Duration) {
            *self.clock.lock().unwrap() += delta;
        }
    }

    async fn fail(cb: &CircuitBreaker) -> Result<(), TestError> {
        cb.call(|| async { Err(TestError::Backend) }).await
    }

    async fn succeed(cb: &CircuitBreaker) -> Result<(), TestError> {
        cb.call(|| async { Ok(()) }).await
    }

    #[tokio::test]
    async fn opens_after_threshold_consecutive_failures_and_skips_the_call() {
        let h = TestHarness::new(3, 1, 1);
        for _ in 0..3 {
            assert_eq!(fail(&h.cb).await, Err(TestError::Backend));
        }
        assert_eq!(h.cb.state(), CircuitBreakerState::Open);

        let invoked = AtomicU32::new(0);
        let result: Result<(), TestError> =
            h.cb.call(|| {
                invoked.fetch_add(1, Ordering::SeqCst);
                async { Ok(()) }
            })
            .await;
        assert_eq!(
            result,
            Err(TestError::Open(
                "service 'db' is temporarily unavailable".into()
            ))
        );
        assert_eq!(invoked.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn one_second_initial_backoff_stays_open_for_at_least_half_a_second() {
        let h = TestHarness::new(1, 1, 1);
        fail(&h.cb).await.unwrap_err();
        assert_eq!(h.cb.state(), CircuitBreakerState::Open);

        h.advance(Duration::from_millis(499));
        assert_eq!(h.cb.state(), CircuitBreakerState::Open);

        h.advance(Duration::from_millis(501));
        assert_eq!(h.cb.state(), CircuitBreakerState::Closed);
    }

    #[tokio::test]
    async fn success_resets_the_failure_streak() {
        let h = TestHarness::new(3, 10, 60);
        fail(&h.cb).await.unwrap_err();
        fail(&h.cb).await.unwrap_err();
        succeed(&h.cb).await.unwrap();
        fail(&h.cb).await.unwrap_err();
        fail(&h.cb).await.unwrap_err();
        assert_eq!(h.cb.state(), CircuitBreakerState::Closed);
    }

    #[tokio::test]
    async fn polling_state_is_read_only_and_does_not_reset_or_transition() {
        let h = TestHarness::new(3, 10, 60);
        for _ in 0..2 {
            fail(&h.cb).await.unwrap_err();
            assert_eq!(h.cb.state(), CircuitBreakerState::Closed);
        }
        fail(&h.cb).await.unwrap_err();
        assert_eq!(h.cb.state(), CircuitBreakerState::Open);

        h.advance(Duration::from_secs(10));
        assert_eq!(h.cb.state(), CircuitBreakerState::Closed);
        assert!(matches!(*h.cb.state.lock().unwrap(), State::Open { .. }));
    }

    #[tokio::test]
    async fn call_with_ignores_non_failure_errors() {
        let h = TestHarness::new(2, 10, 60);
        fail(&h.cb).await.unwrap_err();
        for _ in 0..5 {
            let err: Result<(), TestError> =
                h.cb.call_with(
                    |e| !matches!(e, TestError::Client),
                    || async { Err(TestError::Client) },
                )
                .await;
            assert_eq!(err, Err(TestError::Client));
        }
        assert_eq!(h.cb.state(), CircuitBreakerState::Closed);
    }

    #[tokio::test]
    async fn half_open_admits_only_one_probe_and_closes_on_success() {
        let h = TestHarness::new(2, 10, 60);
        fail(&h.cb).await.unwrap_err();
        fail(&h.cb).await.unwrap_err();
        assert_eq!(h.cb.state(), CircuitBreakerState::Open);

        h.advance(Duration::from_secs(10));

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let probe = tokio::spawn({
            let cb = Arc::clone(&h.cb);
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            async move {
                cb.call(|| async move {
                    entered.notify_one();
                    release.notified().await;
                    Ok::<(), TestError>(())
                })
                .await
            }
        });

        entered.notified().await;
        assert_eq!(h.cb.state(), CircuitBreakerState::Open);
        assert_eq!(
            succeed(&h.cb).await,
            Err(TestError::Open(
                "service 'db' is temporarily unavailable".into()
            ))
        );

        release.notify_one();
        probe.await.unwrap().unwrap();

        fail(&h.cb).await.unwrap_err();
        assert_eq!(
            h.cb.state(),
            CircuitBreakerState::Closed,
            "a half-open breaker would reopen on a single failure"
        );
    }

    #[tokio::test]
    async fn cancelled_half_open_probe_releases_the_probe_slot() {
        let h = TestHarness::new(1, 10, 60);
        fail(&h.cb).await.unwrap_err();
        h.advance(Duration::from_secs(10));

        let entered = Arc::new(Notify::new());
        let handle = tokio::spawn({
            let cb = Arc::clone(&h.cb);
            let entered = Arc::clone(&entered);
            async move {
                cb.call(|| async move {
                    entered.notify_one();
                    std::future::pending::<Result<(), TestError>>().await
                })
                .await
            }
        });

        entered.notified().await;
        handle.abort();
        let _ = handle.await;

        assert_eq!(h.cb.state(), CircuitBreakerState::Closed);
        succeed(&h.cb).await.unwrap();
        assert_eq!(h.cb.state(), CircuitBreakerState::Closed);
    }

    #[tokio::test]
    async fn failed_half_open_probe_reopens_with_exponential_backoff() {
        let h = TestHarness::new(2, 10, 60);
        fail(&h.cb).await.unwrap_err();
        fail(&h.cb).await.unwrap_err();
        h.advance(Duration::from_secs(10));

        assert_eq!(fail(&h.cb).await, Err(TestError::Backend));
        assert_eq!(h.cb.state(), CircuitBreakerState::Open);

        h.advance(Duration::from_secs(9));
        assert_eq!(h.cb.state(), CircuitBreakerState::Open);

        h.advance(Duration::from_secs(11));
        assert_eq!(h.cb.state(), CircuitBreakerState::Closed);
    }

    #[tokio::test]
    async fn stale_pre_open_failures_do_not_trip_a_recovered_breaker() {
        let h = TestHarness::new(2, 10, 60);
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let mut stale_handles = Vec::new();
        for _ in 0..2 {
            let cb = Arc::clone(&h.cb);
            let entered_task = Arc::clone(&entered);
            let release_task = Arc::clone(&release);
            stale_handles.push(tokio::spawn(async move {
                cb.call(|| async move {
                    entered_task.notify_one();
                    release_task.notified().await;
                    Err::<(), TestError>(TestError::Backend)
                })
                .await
            }));
            entered.notified().await;
        }

        fail(&h.cb).await.unwrap_err();
        fail(&h.cb).await.unwrap_err();
        assert_eq!(h.cb.state(), CircuitBreakerState::Open);

        h.advance(Duration::from_secs(10));
        succeed(&h.cb).await.unwrap();
        assert_eq!(h.cb.state(), CircuitBreakerState::Closed);

        release.notify_waiters();
        for handle in stale_handles {
            assert_eq!(handle.await.unwrap(), Err(TestError::Backend));
        }

        assert_eq!(h.cb.state(), CircuitBreakerState::Closed);
    }
}
