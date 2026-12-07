use std::future::Future;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;

use domain_auth::UserStore;
use infra_backup::{BackupConfig, S3Config, S3ErasureLedger};
use infra_jwt::{JwtConfig, JwtCrypto, RedisConfig, RedisSessionStore};
use infra_postgres::{DbConfig, Repository};
use resilience::{CircuitBreaker, CircuitBreakerConfig, HealthIndicator};

mod cli;
mod metrics;
mod seed;
mod server;
mod tracing_init;
mod webauthn;

#[tokio::main]
async fn main() -> ExitCode {
    let command = match cli::parse_args(std::env::args()) {
        Ok(cmd) => cmd,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    match command {
        cli::CliCommand::Help => {
            println!("{}", cli::USAGE);
            ExitCode::SUCCESS
        }
        cli::CliCommand::Migrate { baseline } => {
            tracing_init::init_tracing();
            match infra_postgres::run_migrations_from_env(baseline).await {
                Ok(report) => {
                    tracing::info!(
                        applied = report.applied.len(),
                        baselined = report.baselined.len(),
                        skipped = report.skipped.len(),
                        "migrations.completed"
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    tracing::error!(error = %err, "migrations.failed");
                    eprintln!("Migration failed: {err:#}");
                    ExitCode::FAILURE
                }
            }
        }
        cli::CliCommand::Backup => {
            tracing_init::init_tracing();
            let config = match BackupConfig::from_env() {
                Ok(cfg) => cfg,
                Err(err) => {
                    tracing::error!(error = %err, "backup.config_invalid");
                    eprintln!("Backup configuration error: {err:#}");
                    return ExitCode::FAILURE;
                }
            };
            match infra_backup::run_backup_once(&config).await {
                Ok(report) => {
                    tracing::info!(
                        backup_key = %report.backup_key,
                        encrypted_bytes = report.encrypted_bytes,
                        pruned_backups = report.pruned_backups,
                        surviving_backups = report.surviving_backups,
                        pruned_ledger_entries = report.pruned_ledger_entries,
                        "backup.completed"
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    tracing::error!(error = %err, "backup.failed");
                    eprintln!("Backup failed: {err:#}");
                    ExitCode::FAILURE
                }
            }
        }
        cli::CliCommand::Restore { backup_key } => {
            tracing_init::init_tracing();
            let config = match BackupConfig::from_env() {
                Ok(cfg) => cfg,
                Err(err) => {
                    tracing::error!(error = %err, "restore.config_invalid");
                    eprintln!("Restore configuration error: {err:#}");
                    return ExitCode::FAILURE;
                }
            };
            match infra_backup::run_restore(&config, &backup_key).await {
                Ok(report) => {
                    tracing::info!(
                        backup_key = %report.backup_key,
                        decrypted_bytes = report.decrypted_bytes,
                        ledger_entries_checked = report.ledger_entries_checked,
                        users_erased = report.users_erased,
                        "restore.completed"
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    tracing::error!(error = %err, "restore.failed");
                    eprintln!("Restore failed: {err:#}");
                    ExitCode::FAILURE
                }
            }
        }
        cli::CliCommand::Serve => match serve().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                tracing::error!(error = %err, "server.startup_or_runtime_failed");
                eprintln!("Server failed: {err:#}");
                ExitCode::FAILURE
            }
        },
    }
}

const STARTUP_MAX_ATTEMPTS: usize = 5;
const STARTUP_INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const DEFAULT_PENDING_USER_TTL_SECS: i64 = 3600;
const PENDING_USER_PRUNE_INTERVAL: Duration = Duration::from_secs(15 * 60);

fn pending_user_ttl_secs() -> i64 {
    std::env::var("PENDING_USER_TTL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|&secs| secs > 0)
        .unwrap_or(DEFAULT_PENDING_USER_TTL_SECS)
}

fn spawn_pending_user_pruner(repo: Arc<Repository>, max_age_secs: i64) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(PENDING_USER_PRUNE_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            match repo.prune_expired_pending_users(max_age_secs).await {
                Ok(deleted) if deleted > 0 => {
                    tracing::info!(deleted, max_age_secs, "users.pending_pruned");
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "users.pending_prune_failed");
                }
            }
        }
    });
}

async fn retry_startup<T, E, F, Fut>(dependency: &str, mut op: F) -> anyhow::Result<T>
where
    E: std::fmt::Display,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let mut delay = STARTUP_INITIAL_BACKOFF;
    for attempt in 1..=STARTUP_MAX_ATTEMPTS {
        match op().await {
            Ok(value) => return Ok(value),
            Err(err) if attempt == STARTUP_MAX_ATTEMPTS => {
                anyhow::bail!(
                    "{dependency} unavailable after {STARTUP_MAX_ATTEMPTS} startup attempts: {err}"
                );
            }
            Err(err) => {
                tracing::warn!(
                    dependency,
                    attempt,
                    max_attempts = STARTUP_MAX_ATTEMPTS,
                    retry_in_ms = delay.as_millis() as u64,
                    error = %err,
                    "startup.dependency_retry"
                );
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
        }
    }
    unreachable!()
}

async fn serve() -> anyhow::Result<()> {
    tracing_init::init_tracing();

    let db_config = DbConfig::from_env();
    let db = db_config.try_create_pool()?;
    retry_startup("postgres", || async {
        let conn = db.get().await?;
        conn.simple_query("SELECT 1").await?;
        Ok::<(), anyhow::Error>(())
    })
    .await?;

    let auth_host = Arc::new(http::AuthHostConfig::from_env());
    let ui_branding = Arc::new(
        http::UiBrandingConfig::from_env()
            .map_err(|err| anyhow::anyhow!("Invalid Hosted UI branding configuration: {err}"))?,
    );
    let cors_layer = auth_host.create_cors_layer();

    let webauthn_config = webauthn::WebAuthnConfig::from_env();
    let webauthn = webauthn_config.create_webauthn(auth_host.rp_id(), auth_host.rp_origin());

    let redis_config = RedisConfig::from_env();
    let redis_manager = retry_startup("redis", || redis_config.try_create_conn_manager()).await?;
    let jwt_config = JwtConfig::from_env(auth_host.issuer());

    let circuit_breaker_config = CircuitBreakerConfig::default();
    let db_circuit_breaker = Arc::new(CircuitBreaker::new("database", circuit_breaker_config));
    let redis_circuit_breaker = Arc::new(CircuitBreaker::new("redis", circuit_breaker_config));

    let observer = metrics::prometheus_observer();
    let auth_repo = Arc::new(Repository::new(
        db,
        Arc::clone(&db_circuit_breaker),
        observer.clone(),
    ));
    let token_signer = Arc::new(
        JwtCrypto::from_config(&jwt_config)
            .map_err(|err| anyhow::anyhow!("Failed to initialize JWT key ring: {err}"))?,
    );
    let s3_config = S3Config::from_env().context("Invalid S3 erasure ledger configuration")?;
    let erasure_ledger = Arc::new(
        S3ErasureLedger::from_config(&s3_config)
            .context("Failed to initialize S3 erasure ledger client")?,
    );

    let session_store = Arc::new(RedisSessionStore::new(
        redis_manager,
        token_signer.refresh_token_duration(),
        Arc::clone(&redis_circuit_breaker),
        observer,
    ));
    let auth_service = Arc::new(domain_auth::AuthService::new(
        webauthn,
        Arc::clone(&auth_repo),
        Arc::clone(&token_signer),
        Arc::clone(&session_store),
        Arc::clone(&erasure_ledger),
    ));

    let startup_seed =
        seed::StartupSeedConfig::from_env().context("Invalid startup seed configuration")?;
    retry_startup("postgres_startup_seed", || {
        seed::apply_startup_seed(&auth_service, startup_seed.clone())
    })
    .await?;

    spawn_pending_user_pruner(Arc::clone(&auth_repo), pending_user_ttl_secs());

    let cookie_service = Arc::new(http::CookieService::new(&auth_host));

    let health_indicators = metrics_refreshing_health_indicators(
        &auth_repo,
        &session_store,
        &erasure_ledger,
        Arc::clone(&db_circuit_breaker),
        Arc::clone(&redis_circuit_breaker),
    );

    let state = http::AppState::new(
        auth_service,
        token_signer,
        cookie_service,
        auth_host,
        ui_branding,
        health_indicators,
    );

    let metrics_refresh_repo = Arc::clone(&auth_repo);
    let metrics_refresh_db_cb = Arc::clone(&db_circuit_breaker);
    let metrics_refresh_redis_cb = Arc::clone(&redis_circuit_breaker);
    let internal_app =
        http::create_internal_router(state.clone()).layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let repo = Arc::clone(&metrics_refresh_repo);
                let db_cb = Arc::clone(&metrics_refresh_db_cb);
                let redis_cb = Arc::clone(&metrics_refresh_redis_cb);
                async move {
                    if req.uri().path() == "/metrics" {
                        metrics::update_db_pool_stats(repo.pool_stats());
                        metrics::update_circuit_breaker_state("database", db_cb.state());
                        metrics::update_circuit_breaker_state("redis", redis_cb.state());
                    }
                    next.run(req).await
                }
            },
        ));
    let public_app = http::create_router(state).layer(cors_layer);

    let server_config = server::ServerConfig::from_env()?;
    server::start_servers(public_app, internal_app, &server_config).await
}

/// The repository and session store double as health indicators; each check on
/// `/healthz` also refreshes the pool and circuit-breaker Prometheus gauges.
fn metrics_refreshing_health_indicators(
    auth_repo: &Arc<Repository>,
    session_store: &Arc<RedisSessionStore>,
    erasure_ledger: &Arc<S3ErasureLedger>,
    db_circuit_breaker: Arc<CircuitBreaker>,
    redis_circuit_breaker: Arc<CircuitBreaker>,
) -> Vec<Arc<dyn HealthIndicator>> {
    let db_indicator = Arc::new(metrics::ObservedHealthIndicator::new(
        Arc::clone(auth_repo),
        {
            let repo = Arc::clone(auth_repo);
            move || {
                metrics::update_db_pool_stats(repo.pool_stats());
                metrics::update_circuit_breaker_state("database", db_circuit_breaker.state());
            }
        },
    ));
    let redis_indicator = Arc::new(metrics::ObservedHealthIndicator::new(
        Arc::clone(session_store),
        move || {
            metrics::update_circuit_breaker_state("redis", redis_circuit_breaker.state());
        },
    ));
    let ledger_indicator: Arc<dyn HealthIndicator> = Arc::<S3ErasureLedger>::clone(erasure_ledger);
    vec![db_indicator, redis_indicator, ledger_indicator]
}
