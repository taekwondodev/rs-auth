use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use domain_auth::{DomainError, UserId, UserStore};
use resilience::{CircuitBreaker, CircuitBreakerConfig};
use uuid::Uuid;

use crate::{DbConfig, Repository};

/// Binds and immediately drops an ephemeral local socket so every connection
/// attempt is refused cleanly without hardcoding a privileged port.
fn unreachable_repository(failure_threshold: u32) -> Repository {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);

    let config = DbConfig {
        host: "127.0.0.1".into(),
        port,
        user: "unused".into(),
        password: "unused".into(),
        dbname: "unused".into(),
        max_size: 1,
        connection_timeout: Duration::from_secs(2),
        wait_timeout: Duration::from_secs(2),
        recycle_timeout: Duration::from_secs(2),
        statement_timeout_ms: 5_000,
    };
    let breaker = CircuitBreaker::new(
        "database",
        CircuitBreakerConfig {
            failure_threshold,
            ..CircuitBreakerConfig::default()
        },
    );
    Repository::new(config.create_pool(), Arc::new(breaker), None)
}

#[tokio::test]
async fn repeated_backend_failures_open_the_breaker_as_service_unavailable() {
    let repo = unreachable_repository(2);
    let user = UserId::new(Uuid::new_v4());

    for _ in 0..2 {
        let err = repo.get_user_by_id(user).await.unwrap_err();
        assert!(matches!(err, DomainError::Internal(_)), "got {err:?}");
    }

    let err = repo.get_user_by_id(user).await.unwrap_err();
    assert!(
        matches!(
            &err,
            DomainError::ServiceUnavailable(msg)
                if msg == "service 'database' is temporarily unavailable"
        ),
        "got {err:?}"
    );
}
