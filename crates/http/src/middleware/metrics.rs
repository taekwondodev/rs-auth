//! Business and HTTP Prometheus counters/histograms plus the `/metrics` axum
//! handler. All metrics register on the shared `prometheus` global registry so
//! `/metrics` exposes real HTTP latency histograms alongside domain counters.
use std::sync::LazyLock;
use std::time::Instant;

use axum::{
    extract::{MatchedPath, Request},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};

pub static HTTP_REQUEST_DURATION: LazyLock<prometheus::HistogramVec> = LazyLock::new(|| {
    prometheus::register_histogram_vec!(
        "http_requests_duration_seconds",
        "HTTP request latency in seconds",
        &["method", "path", "status"],
        vec![
            0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0
        ]
    )
    .unwrap()
});

pub static HTTP_REQUESTS_TOTAL: LazyLock<prometheus::CounterVec> = LazyLock::new(|| {
    prometheus::register_counter_vec!(
        "http_requests_total",
        "Total number of HTTP requests handled",
        &["method", "path", "status"]
    )
    .unwrap()
});

pub static REGISTRATION_ATTEMPTS: LazyLock<prometheus::CounterVec> = LazyLock::new(|| {
    prometheus::register_counter_vec!(
        "webauthn_registration_attempts_total",
        "Total number of WebAuthn registration attempts",
        &["status"]
    )
    .unwrap()
});

pub static LOGIN_ATTEMPTS: LazyLock<prometheus::CounterVec> = LazyLock::new(|| {
    prometheus::register_counter_vec!(
        "webauthn_login_attempts_total",
        "Total number of WebAuthn login attempts",
        &["status"]
    )
    .unwrap()
});

pub static TOKEN_OPERATIONS: LazyLock<prometheus::CounterVec> = LazyLock::new(|| {
    prometheus::register_counter_vec!(
        "jwt_token_operations_total",
        "Total number of JWT token operations",
        &["operation", "status"]
    )
    .unwrap()
});

pub static REGISTRATION_CONFLICTS: LazyLock<prometheus::CounterVec> = LazyLock::new(|| {
    prometheus::register_counter_vec!(
        "webauthn_username_conflict_total",
        "Registration attempts hitting an existing username: taken (active user) or resumed (incomplete registration)",
        &["outcome"]
    )
    .unwrap()
});

pub static HEALTH_CHECKS: LazyLock<prometheus::CounterVec> = LazyLock::new(|| {
    prometheus::register_counter_vec!(
        "health_check_requests_total",
        "Total number of health check requests",
        &["status"]
    )
    .unwrap()
});

pub static CREDENTIAL_OPERATIONS: LazyLock<prometheus::CounterVec> = LazyLock::new(|| {
    prometheus::register_counter_vec!(
        "credential_operations_total",
        "Total number of passkey management operations (add_begin, add_finish, list, remove)",
        &["operation", "status"]
    )
    .unwrap()
});

pub static RECOVERY_OPERATIONS: LazyLock<prometheus::CounterVec> = LazyLock::new(|| {
    prometheus::register_counter_vec!(
        "recovery_operations_total",
        "Total number of account-recovery operations (generate, rotate, begin, finish)",
        &["operation", "status"]
    )
    .unwrap()
});

fn normalize_http_method(method: &axum::http::Method) -> &'static str {
    match *method {
        axum::http::Method::GET => "GET",
        axum::http::Method::POST => "POST",
        axum::http::Method::PUT => "PUT",
        axum::http::Method::PATCH => "PATCH",
        axum::http::Method::DELETE => "DELETE",
        axum::http::Method::HEAD => "HEAD",
        axum::http::Method::OPTIONS => "OPTIONS",
        _ => "OTHER",
    }
}

/// Records HTTP request duration and count on the shared `prometheus` registry
/// using Axum's matched route pattern and a fixed HTTP method allowlist to
/// prevent unbounded label cardinality.
pub async fn track_http_metrics(req: Request, next: Next) -> Response {
    let method = normalize_http_method(req.method());
    let path = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
    let start = Instant::now();

    let response = next.run(req).await;

    let elapsed = start.elapsed().as_secs_f64();
    let status = response.status().as_u16().to_string();
    HTTP_REQUEST_DURATION
        .with_label_values(&[method, path.as_str(), status.as_str()])
        .observe(elapsed);
    HTTP_REQUESTS_TOTAL
        .with_label_values(&[method, path.as_str(), status.as_str()])
        .inc();

    response
}

/// Get Prometheus metrics
///
/// Returns all metrics in Prometheus format for scraping by monitoring systems
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/metrics",
    tag = "Monitoring",
    responses(
        (status = 200, description = "Prometheus metrics", content_type = "text/plain"),
        (status = 500, description = "Internal server error")
    )
))]
pub async fn metrics_handler() -> impl IntoResponse {
    let encoder = prometheus::TextEncoder::new();
    let metric_families = prometheus::gather();

    match encoder.encode_to_string(&metric_families) {
        Ok(metrics) => (StatusCode::OK, metrics),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            String::from("Failed to encode metrics"),
        ),
    }
}

pub fn track_registration_conflict(outcome: &str) {
    REGISTRATION_CONFLICTS.with_label_values(&[outcome]).inc();
}

pub fn track_registration_attempt(success: bool) {
    let status = if success { "success" } else { "failure" };
    REGISTRATION_ATTEMPTS.with_label_values(&[status]).inc();
}

pub fn track_login_attempt(success: bool) {
    let status = if success { "success" } else { "failure" };
    LOGIN_ATTEMPTS.with_label_values(&[status]).inc();
}

pub fn track_token_operation(operation: &str, success: bool) {
    let status = if success { "success" } else { "failure" };
    TOKEN_OPERATIONS
        .with_label_values(&[operation, status])
        .inc();
}

pub fn track_health_check(success: bool) {
    let status = if success { "healthy" } else { "unhealthy" };
    HEALTH_CHECKS.with_label_values(&[status]).inc();
}

pub fn track_credential_operation(operation: &str, success: bool) {
    let status = if success { "success" } else { "failure" };
    CREDENTIAL_OPERATIONS
        .with_label_values(&[operation, status])
        .inc();
}

pub fn track_recovery_operation(operation: &str, success: bool) {
    let status = if success { "success" } else { "failure" };
    RECOVERY_OPERATIONS
        .with_label_values(&[operation, status])
        .inc();
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::routing::get;
    use tower::ServiceExt;

    #[tokio::test]
    async fn metrics_handler_exposes_http_request_duration_histograms_and_counters() {
        let app = Router::new()
            .route("/probe-target", get(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn(track_http_metrics));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/probe-target")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let scrape = metrics_handler().await.into_response();
        assert_eq!(scrape.status(), StatusCode::OK);
        let body = axum::body::to_bytes(scrape.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(text.contains("http_requests_duration_seconds_bucket"));
        assert!(text.contains("http_requests_total"));
        assert!(text.contains("/probe-target"));

        assert_eq!(
            normalize_http_method(&axum::http::Method::from_bytes(b"CUSTOM1").unwrap()),
            "OTHER"
        );
    }
}
