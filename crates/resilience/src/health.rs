use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthStatus {
    Healthy,
    Unhealthy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceHealth {
    pub status: HealthStatus,
    pub message: Box<str>,
    pub response_time_ms: Option<u64>,
}

/// A single checkable dependency (database, cache, file, external API, ...).
///
/// Dyn-safe by hand (`Pin<Box<dyn Future>>` instead of `impl Future`) because
/// it is used as `Arc<dyn HealthIndicator>`: the set of checked resources is
/// open-ended and heterogeneous, unlike ports that stay generic bounds.
pub trait HealthIndicator: Send + Sync {
    /// Stable key in the aggregated report (e.g. "database", "redis").
    fn name(&self) -> &'static str;

    fn check(&self) -> Pin<Box<dyn Future<Output = ServiceHealth> + Send + '_>>;
}

/// Carries no timestamp: stamping the response time is a presentation concern.
#[derive(Debug)]
pub struct HealthReport {
    pub checks: BTreeMap<&'static str, ServiceHealth>,
}

impl HealthReport {
    pub fn is_healthy(&self) -> bool {
        self.checks
            .values()
            .all(|h| h.status == HealthStatus::Healthy)
    }
}

/// Runs every indicator concurrently. A panicking indicator is recorded as
/// `Unhealthy` under its name so `HealthReport::is_healthy` reflects the fault.
pub async fn check_all(indicators: &[Arc<dyn HealthIndicator>]) -> HealthReport {
    let expected_names: Vec<&'static str> = indicators.iter().map(|i| i.name()).collect();
    let mut set = tokio::task::JoinSet::new();
    for indicator in indicators {
        let indicator = Arc::clone(indicator);
        set.spawn(async move { (indicator.name(), indicator.check().await) });
    }

    let mut checks = BTreeMap::new();
    while let Some(result) = set.join_next().await {
        if let Ok((name, health)) = result {
            checks.insert(name, health);
        }
    }
    for name in expected_names {
        checks.entry(name).or_insert_with(|| ServiceHealth {
            status: HealthStatus::Unhealthy,
            message: format!("{name} health check failed unexpectedly").into(),
            response_time_ms: None,
        });
    }
    HealthReport { checks }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(&'static str, HealthStatus);

    impl HealthIndicator for Fixed {
        fn name(&self) -> &'static str {
            self.0
        }

        fn check(&self) -> Pin<Box<dyn Future<Output = ServiceHealth> + Send + '_>> {
            Box::pin(async move {
                ServiceHealth {
                    status: self.1,
                    message: "fixed".into(),
                    response_time_ms: None,
                }
            })
        }
    }

    struct Panicking(&'static str);

    impl HealthIndicator for Panicking {
        fn name(&self) -> &'static str {
            self.0
        }

        fn check(&self) -> Pin<Box<dyn Future<Output = ServiceHealth> + Send + '_>> {
            Box::pin(async move {
                panic!("simulated indicator panic");
            })
        }
    }

    #[tokio::test]
    async fn check_all_reports_every_indicator_and_any_unhealthy_fails_the_report() {
        let healthy: Vec<Arc<dyn HealthIndicator>> = vec![
            Arc::new(Fixed("database", HealthStatus::Healthy)),
            Arc::new(Fixed("redis", HealthStatus::Healthy)),
        ];
        let report = check_all(&healthy).await;
        assert_eq!(
            report.checks.keys().copied().collect::<Vec<_>>(),
            ["database", "redis"]
        );
        assert!(report.is_healthy());

        let degraded: Vec<Arc<dyn HealthIndicator>> = vec![
            Arc::new(Fixed("database", HealthStatus::Healthy)),
            Arc::new(Fixed("redis", HealthStatus::Unhealthy)),
        ];
        assert!(!check_all(&degraded).await.is_healthy());
    }

    #[tokio::test]
    async fn check_all_marks_panicking_indicator_as_unhealthy() {
        let indicators: Vec<Arc<dyn HealthIndicator>> = vec![
            Arc::new(Fixed("database", HealthStatus::Healthy)),
            Arc::new(Panicking("redis")),
        ];
        let report = check_all(&indicators).await;
        assert!(!report.is_healthy());
        let redis = report.checks.get("redis").expect("redis entry present");
        assert_eq!(redis.status, HealthStatus::Unhealthy);
        assert_eq!(redis.response_time_ms, None);
    }

    struct BarrierIndicator(&'static str, Arc<tokio::sync::Barrier>);

    impl HealthIndicator for BarrierIndicator {
        fn name(&self) -> &'static str {
            self.0
        }

        fn check(&self) -> Pin<Box<dyn Future<Output = ServiceHealth> + Send + '_>> {
            let barrier = Arc::clone(&self.1);
            Box::pin(async move {
                barrier.wait().await;
                ServiceHealth {
                    status: HealthStatus::Healthy,
                    message: "concurrent".into(),
                    response_time_ms: Some(0),
                }
            })
        }
    }

    #[tokio::test]
    async fn check_all_runs_indicators_concurrently() {
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let indicators: Vec<Arc<dyn HealthIndicator>> = vec![
            Arc::new(BarrierIndicator("database", Arc::clone(&barrier))),
            Arc::new(BarrierIndicator("redis", barrier)),
        ];
        let report = check_all(&indicators).await;
        assert!(report.is_healthy());
        assert_eq!(report.checks.len(), 2);
    }
}
