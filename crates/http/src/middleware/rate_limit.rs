use std::collections::HashMap;
use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tokio::sync::Semaphore;

pub const DEFAULT_PUBLIC_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_INTERNAL_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_AUTH_RATE_LIMIT_BURST: u32 = 30;
pub const DEFAULT_AUTH_RATE_LIMIT_REFILL_PER_SEC: u32 = 5;
pub const DEFAULT_AUTH_MAX_CONCURRENT: usize = 64;

const MAX_TRACKED_IPS: usize = 10_000;
/// Slots freed per sweep once the table is full, so the O(n) sweep runs once
/// per batch of new client IPs instead of on every new IP.
const EVICTION_BATCH: usize = MAX_TRACKED_IPS / 10;
const STALE_BUCKET_SECS: u64 = 300;

/// Per-instance HTTP timeout, concurrency, and rate-limit parameters.
#[derive(Debug, Clone, Copy)]
pub struct HttpLimitsConfig {
    pub public_timeout: Duration,
    pub internal_timeout: Duration,
    pub auth_rate_limit_burst: u32,
    pub auth_rate_limit_refill_per_sec: u32,
    pub auth_max_concurrent: usize,
    pub trusted_proxy_hops: usize,
}

impl Default for HttpLimitsConfig {
    fn default() -> Self {
        Self {
            public_timeout: Duration::from_secs(DEFAULT_PUBLIC_TIMEOUT_SECS),
            internal_timeout: Duration::from_secs(DEFAULT_INTERNAL_TIMEOUT_SECS),
            auth_rate_limit_burst: DEFAULT_AUTH_RATE_LIMIT_BURST,
            auth_rate_limit_refill_per_sec: DEFAULT_AUTH_RATE_LIMIT_REFILL_PER_SEC,
            auth_max_concurrent: DEFAULT_AUTH_MAX_CONCURRENT,
            trusted_proxy_hops: 0,
        }
    }
}

impl HttpLimitsConfig {
    pub fn from_env() -> Self {
        Self::from_lookup(|k| env::var(k).ok())
    }

    pub(crate) fn from_lookup<F>(get: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let defaults = Self::default();
        Self {
            public_timeout: Duration::from_secs(parse_positive_u64(
                get("PUBLIC_REQUEST_TIMEOUT_SECS"),
                defaults.public_timeout.as_secs(),
            )),
            internal_timeout: Duration::from_secs(parse_positive_u64(
                get("INTERNAL_REQUEST_TIMEOUT_SECS"),
                defaults.internal_timeout.as_secs(),
            )),
            auth_rate_limit_burst: parse_positive_u32(
                get("AUTH_RATE_LIMIT_BURST"),
                defaults.auth_rate_limit_burst,
            ),
            auth_rate_limit_refill_per_sec: parse_positive_u32(
                get("AUTH_RATE_LIMIT_REFILL_PER_SEC"),
                defaults.auth_rate_limit_refill_per_sec,
            ),
            auth_max_concurrent: parse_positive_usize(
                get("AUTH_MAX_CONCURRENT_REQUESTS"),
                defaults.auth_max_concurrent,
            ),
            trusted_proxy_hops: get("TRUSTED_PROXY_HOPS")
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(defaults.trusted_proxy_hops),
        }
    }
}

fn parse_positive_u64(raw: Option<String>, default: u64) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

fn parse_positive_u32(raw: Option<String>, default: u32) -> u32 {
    raw.and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

fn parse_positive_usize(raw: Option<String>, default: usize) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

/// Process-local concurrency cap and per-IP token bucket protecting public auth
/// routes from overload without adding Redis round-trips.
#[derive(Clone)]
pub struct AuthRouteGuard {
    semaphore: Arc<Semaphore>,
    buckets: Arc<Mutex<HashMap<IpAddr, TokenBucket>>>,
    burst: f64,
    refill_per_sec: f64,
    trusted_proxy_hops: usize,
}

impl AuthRouteGuard {
    pub fn new(config: HttpLimitsConfig) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(config.auth_max_concurrent.max(1))),
            buckets: Arc::new(Mutex::new(HashMap::new())),
            burst: f64::from(config.auth_rate_limit_burst.max(1)),
            refill_per_sec: f64::from(config.auth_rate_limit_refill_per_sec.max(1)),
            trusted_proxy_hops: config.trusted_proxy_hops,
        }
    }

    fn take_token(&self, ip: IpAddr, now: Instant) -> Result<(), u64> {
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if map.len() >= MAX_TRACKED_IPS && !map.contains_key(&ip) {
            evict_buckets(&mut map, now);
        }

        let bucket = map.entry(ip).or_insert_with(|| TokenBucket {
            tokens: self.burst,
            last_refill: now,
        });

        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.burst);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = 1.0 - bucket.tokens;
            let wait_secs = (deficit / self.refill_per_sec).ceil().max(1.0) as u64;
            Err(wait_secs)
        }
    }
}

/// Drops stale buckets, then the least recently refilled ones until
/// `EVICTION_BATCH` slots are free.
fn evict_buckets(map: &mut HashMap<IpAddr, TokenBucket>, now: Instant) {
    let stale_cutoff = Duration::from_secs(STALE_BUCKET_SECS);
    map.retain(|_, bucket| now.saturating_duration_since(bucket.last_refill) < stale_cutoff);

    let excess = map.len().saturating_sub(MAX_TRACKED_IPS - EVICTION_BATCH);
    if excess == 0 {
        return;
    }
    let mut by_age: Vec<(Instant, IpAddr)> = map
        .iter()
        .map(|(ip, bucket)| (bucket.last_refill, *ip))
        .collect();
    by_age.select_nth_unstable(excess - 1);
    for (_, ip) in &by_age[..excess] {
        map.remove(ip);
    }
}

/// Resolves the rate-limit client IP from TCP peer `ConnectInfo` by default so
/// unauthenticated callers cannot spoof `X-Forwarded-For`. When
/// `trusted_proxy_hops > 0` (e.g. behind Envoy Gateway), strips that many
/// right-most proxy hops from `X-Forwarded-For` and picks the client IP before
/// the trusted proxy boundary.
fn resolve_client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trusted_proxy_hops: usize,
) -> IpAddr {
    if trusted_proxy_hops > 0
        && let Some(raw) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
    {
        let ips: Vec<IpAddr> = raw
            .split(',')
            .filter_map(|part| part.trim().parse::<IpAddr>().ok())
            .collect();
        if let Some(idx) = ips.len().checked_sub(trusted_proxy_hops)
            && let Some(&client_ip) = ips.get(idx)
        {
            return client_ip;
        }
    }
    peer.map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |addr| addr.ip())
}

fn retry_after_response(
    status: StatusCode,
    retry_after_secs: u64,
    error: &'static str,
) -> Response {
    let mut resp = (status, axum::Json(serde_json::json!({ "error": error }))).into_response();
    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

pub async fn enforce_auth_limits(
    State(guard): State<AuthRouteGuard>,
    req: Request,
    next: Next,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let client_ip = resolve_client_ip(req.headers(), peer, guard.trusted_proxy_hops);

    if let Err(retry_after) = guard.take_token(client_ip, Instant::now()) {
        return retry_after_response(
            StatusCode::TOO_MANY_REQUESTS,
            retry_after,
            "Too many requests",
        );
    }

    let Ok(_permit) = Arc::clone(&guard.semaphore).try_acquire_owned() else {
        return retry_after_response(
            StatusCode::SERVICE_UNAVAILABLE,
            1,
            "Service temporarily busy",
        );
    };

    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::routing::post;
    use tokio::sync::Notify;
    use tower::ServiceExt;
    use tower_http::timeout::TimeoutLayer;

    #[test]
    fn token_bucket_enforces_burst_and_refill_deterministically_with_explicit_clock() {
        let cfg = HttpLimitsConfig {
            auth_rate_limit_burst: 2,
            auth_rate_limit_refill_per_sec: 1,
            auth_max_concurrent: 8,
            trusted_proxy_hops: 0,
            ..HttpLimitsConfig::default()
        };
        let guard = AuthRouteGuard::new(cfg);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let t0 = Instant::now();

        assert_eq!(guard.take_token(ip, t0), Ok(()));
        assert_eq!(guard.take_token(ip, t0), Ok(()));
        assert_eq!(guard.take_token(ip, t0), Err(1));
        assert_eq!(guard.take_token(ip, t0 + Duration::from_secs(1)), Ok(()));
        assert_eq!(guard.take_token(ip, t0 + Duration::from_secs(1)), Err(1));

        let mut proxy_headers = HeaderMap::new();
        proxy_headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.99, 203.0.113.42"),
        );
        assert_eq!(
            resolve_client_ip(&proxy_headers, None, 1),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            resolve_client_ip(&proxy_headers, None, 0),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }

    fn table_ip(i: usize) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + u32::try_from(i).unwrap()))
    }

    /// Fills the table with `stale_count` buckets older than the stale cutoff,
    /// then fresh ones refilled in index order, and returns a time just after.
    fn full_table_with_stale_prefix(guard: &AuthRouteGuard, stale_count: usize) -> Instant {
        let t0 = Instant::now();
        let fresh_start = t0 + Duration::from_secs(STALE_BUCKET_SECS + 1);
        for i in 0..MAX_TRACKED_IPS {
            let seen_at = if i < stale_count {
                t0
            } else {
                fresh_start + Duration::from_millis(u64::try_from(i).unwrap())
            };
            assert_eq!(guard.take_token(table_ip(i), seen_at), Ok(()));
        }
        fresh_start + Duration::from_secs(60)
    }

    #[test]
    fn full_table_evicts_stale_then_oldest_buckets_in_one_batch() {
        let guard = AuthRouteGuard::new(HttpLimitsConfig::default());
        let now = full_table_with_stale_prefix(&guard, 100);
        let newcomer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

        assert_eq!(guard.take_token(newcomer, now), Ok(()));

        let map = guard.buckets.lock().unwrap();
        assert_eq!(map.len(), MAX_TRACKED_IPS - EVICTION_BATCH + 1);
        assert!(map.contains_key(&newcomer));
        assert!(
            (0..EVICTION_BATCH).all(|i| !map.contains_key(&table_ip(i))),
            "stale buckets and then the oldest fresh ones must be evicted"
        );
        assert!(
            (EVICTION_BATCH..MAX_TRACKED_IPS).all(|i| map.contains_key(&table_ip(i))),
            "buckets newer than the evicted batch must keep their state"
        );
    }

    #[test]
    fn full_table_drops_every_stale_bucket_and_keeps_all_fresh_ones() {
        let guard = AuthRouteGuard::new(HttpLimitsConfig::default());
        let stale_count = EVICTION_BATCH + EVICTION_BATCH / 2;
        let now = full_table_with_stale_prefix(&guard, stale_count);
        let newcomer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

        assert_eq!(guard.take_token(newcomer, now), Ok(()));

        let map = guard.buckets.lock().unwrap();
        assert_eq!(map.len(), MAX_TRACKED_IPS - stale_count + 1);
        assert!(map.contains_key(&newcomer));
        assert!(
            (0..stale_count).all(|i| !map.contains_key(&table_ip(i))),
            "every stale bucket must be dropped"
        );
        assert!(
            (stale_count..MAX_TRACKED_IPS).all(|i| map.contains_key(&table_ip(i))),
            "no fresh bucket may be evicted when stale ones free enough slots"
        );
    }

    #[tokio::test]
    async fn rate_limiter_ignores_spoofed_xff_and_returns_429_with_retry_after() {
        let cfg = HttpLimitsConfig {
            auth_rate_limit_burst: 1,
            auth_rate_limit_refill_per_sec: 1,
            auth_max_concurrent: 8,
            trusted_proxy_hops: 0,
            ..HttpLimitsConfig::default()
        };
        let guard = AuthRouteGuard::new(cfg);
        let app = Router::new()
            .route("/limited", post(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn_with_state(
                guard,
                enforce_auth_limits,
            ));

        let first = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/limited")
                    .header("x-forwarded-for", "198.51.100.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);

        let second = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/limited")
                    .header("x-forwarded-for", "198.51.100.2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(second.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn concurrency_cap_returns_503_with_retry_after_while_real_request_is_in_flight() {
        let cfg = HttpLimitsConfig {
            auth_rate_limit_burst: 10,
            auth_rate_limit_refill_per_sec: 10,
            auth_max_concurrent: 1,
            ..HttpLimitsConfig::default()
        };
        let guard = AuthRouteGuard::new(cfg);
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let app = Router::new()
            .route(
                "/busy",
                post({
                    let entered = Arc::clone(&entered);
                    let release = Arc::clone(&release);
                    move || {
                        let entered = Arc::clone(&entered);
                        let release = Arc::clone(&release);
                        async move {
                            entered.notify_one();
                            release.notified().await;
                            StatusCode::OK
                        }
                    }
                }),
            )
            .layer(axum::middleware::from_fn_with_state(
                guard,
                enforce_auth_limits,
            ));

        let inflight = tokio::spawn({
            let app = app.clone();
            async move {
                app.oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/busy")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        });
        entered.notified().await;

        let saturated = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/busy")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(saturated.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(saturated.headers().get(header::RETRY_AFTER).unwrap(), "1");

        release.notify_one();
        assert_eq!(inflight.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn timeout_layer_returns_504_for_stalled_handlers() {
        let app = Router::new()
            .route(
                "/slow",
                post(|| async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    StatusCode::OK
                }),
            )
            .layer(TimeoutLayer::with_status_code(
                StatusCode::GATEWAY_TIMEOUT,
                Duration::from_millis(25),
            ));

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/slow")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
    }
}
