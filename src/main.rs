use std::process::ExitCode;
use std::sync::Arc;

use infra_backup::{BackupConfig, ErasureLedgerConfig, FileErasureLedger};
use infra_jwt::{JwtConfig, JwtCrypto, RedisConfig, RedisSessionStore};
use infra_postgres::{DbConfig, Repository};
use rs_repository_utils::{CircuitBreaker, CircuitBreakerConfig, HealthIndicator};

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
        cli::CliCommand::Backup { daemon } => {
            tracing_init::init_tracing();
            let config = match BackupConfig::from_env() {
                Ok(cfg) => cfg,
                Err(err) => {
                    tracing::error!(error = %err, "backup.config_invalid");
                    eprintln!("Backup configuration error: {err:#}");
                    return ExitCode::FAILURE;
                }
            };
            if daemon {
                match infra_backup::run_backup_daemon(&config).await {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => {
                        tracing::error!(error = %err, "backup.daemon_failed");
                        eprintln!("Backup daemon failed: {err:#}");
                        ExitCode::FAILURE
                    }
                }
            } else {
                match infra_backup::run_backup_once(&config).await {
                    Ok(report) => {
                        tracing::info!(
                            backup_path = %report.backup_path.display(),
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
        }
        cli::CliCommand::Restore { backup_file } => {
            tracing_init::init_tracing();
            let config = match BackupConfig::from_env() {
                Ok(cfg) => cfg,
                Err(err) => {
                    tracing::error!(error = %err, "restore.config_invalid");
                    eprintln!("Restore configuration error: {err:#}");
                    return ExitCode::FAILURE;
                }
            };
            match infra_backup::run_restore(&config, &backup_file).await {
                Ok(report) => {
                    tracing::info!(
                        backup_path = %report.backup_path.display(),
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
        cli::CliCommand::Serve => {
            serve().await;
            ExitCode::SUCCESS
        }
    }
}

async fn serve() {
    tracing_init::init_tracing();

    let db_config = DbConfig::from_env();
    let db = db_config.create_pool();

    let auth_host = Arc::new(http::AuthHostConfig::from_env());
    let ui_branding = Arc::new(
        http::UiBrandingConfig::from_env().expect("Invalid Hosted UI branding configuration"),
    );
    let cors_layer = auth_host.create_cors_layer();

    let webauthn_config = webauthn::WebAuthnConfig::from_env();
    let webauthn = webauthn_config.create_webauthn(auth_host.rp_id(), auth_host.rp_origin());

    let redis_config = RedisConfig::from_env();
    let redis_manager = redis_config.create_conn_manager().await;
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
            .expect("Failed to initialize JWT key ring from JwtConfig"),
    );
    let erasure_ledger_config =
        ErasureLedgerConfig::from_env().expect("Invalid erasure ledger configuration");
    let erasure_ledger = Arc::new(FileErasureLedger::from_config(&erasure_ledger_config));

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
        seed::StartupSeedConfig::from_env().expect("Invalid startup seed configuration");
    seed::apply_startup_seed(&auth_service, startup_seed)
        .await
        .expect("Failed to apply startup seed");

    let cookie_service = Arc::new(http::CookieService::new(&auth_host));

    let health_indicators = metrics_refreshing_health_indicators(
        &auth_repo,
        &session_store,
        &erasure_ledger,
        db_circuit_breaker,
        redis_circuit_breaker,
    );

    let state = http::AppState::new(
        auth_service,
        token_signer,
        cookie_service,
        auth_host,
        ui_branding,
        health_indicators,
    );

    let internal_app = http::create_internal_router(state.clone());
    let public_app = http::create_router(state).layer(cors_layer);

    let server_config = server::ServerConfig::from_env();
    server::start_servers(public_app, internal_app, &server_config).await;
}

/// The repository and session store double as health indicators; each check on
/// `/healthz` also refreshes the pool and circuit-breaker Prometheus gauges.
fn metrics_refreshing_health_indicators(
    auth_repo: &Arc<Repository>,
    session_store: &Arc<RedisSessionStore>,
    erasure_ledger: &Arc<FileErasureLedger>,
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
    let ledger_indicator: Arc<dyn HealthIndicator> =
        Arc::<FileErasureLedger>::clone(erasure_ledger);
    vec![db_indicator, redis_indicator, ledger_indicator]
}
