use std::process::ExitCode;
use std::sync::Arc;

use infra_jwt::{Jwt, JwtConfig, RedisConfig};
use infra_postgres::{DbConfig, Repository};
use rs_repository_utils::{CircuitBreaker, CircuitBreakerConfig};

mod cli;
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
        cli::CliCommand::Serve => {
            serve().await;
            ExitCode::SUCCESS
        }
    }
}

async fn serve() {
    tracing_init::init_tracing();

    // --- infra-postgres: db pool + circuit breaker ---
    let db_config = DbConfig::from_env();
    let db = db_config.create_pool();

    // --- http: central auth host config (AUTH_PUBLIC_URL + WEBAUTHN_RP_ID) ---
    let auth_host = Arc::new(http::AuthHostConfig::from_env());
    let cors_layer = auth_host.create_cors_layer();

    // --- Webauthn: wired here since it fits neither infra crate cleanly ---
    let webauthn_config = webauthn::WebAuthnConfig::from_env();
    let webauthn = webauthn_config.create_webauthn(auth_host.rp_id(), auth_host.rp_origin());

    // --- infra-jwt: redis connection manager + jwt key ring (issuer derived from AUTH_PUBLIC_URL) ---
    let redis_config = RedisConfig::from_env();
    let redis_manager = redis_config.create_conn_manager().await;
    let jwt_config = JwtConfig::from_env(auth_host.issuer());

    let circuit_breaker_config = CircuitBreakerConfig::default();
    let db_circuit_breaker = Arc::new(CircuitBreaker::new("database", circuit_breaker_config));
    let redis_circuit_breaker = Arc::new(CircuitBreaker::new("redis", circuit_breaker_config));

    // --- composition root: pick concrete R=Repository, J=Jwt and monomorphize ---
    let auth_repo = Arc::new(Repository::new(db, db_circuit_breaker));
    let jwt_service = Arc::new(Jwt::new(&jwt_config, redis_manager, redis_circuit_breaker));
    let auth_service = Arc::new(domain_auth::AuthService::new(
        webauthn,
        Arc::clone(&auth_repo),
        Arc::clone(&jwt_service),
    ));

    // --- optional declarative startup seed (bootstrap admin key + OAuth clients) ---
    let startup_seed =
        seed::StartupSeedConfig::from_env().expect("Invalid startup seed configuration");
    seed::apply_startup_seed(&auth_service, startup_seed)
        .await
        .expect("Failed to apply startup seed");

    let cookie_service = Arc::new(http::CookieService::new(&auth_host));

    // Same underlying Repository/Jwt instances double as health indicators —
    // no separate connection/pool, just another trait implemented on them.
    let health_indicators: Vec<Arc<dyn rs_repository_utils::HealthIndicator>> = vec![
        Arc::clone(&auth_repo) as Arc<dyn rs_repository_utils::HealthIndicator>,
        Arc::clone(&jwt_service) as Arc<dyn rs_repository_utils::HealthIndicator>,
    ];

    let state = http::AppState {
        auth_service,
        jwt_service,
        cookie_service,
        auth_host,
        health_indicators,
    };

    let internal_app = http::create_internal_router(state.clone());
    let public_app = http::create_router(state).layer(cors_layer);

    let server_config = server::ServerConfig::from_env();
    server::start_servers(public_app, internal_app, &server_config).await
}
