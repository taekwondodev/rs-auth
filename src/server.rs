//! Pure process bootstrap — starts the axum servers and handles graceful
//! shutdown. Doesn't touch any of `http`'s internal types (just `axum::Router`),
//! so it stays in the `rs-auth` bin crate rather than in `http` itself.
use std::env;
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use tokio::net::TcpListener;
use tokio::sync::watch;

const DEFAULT_SHUTDOWN_DRAIN_SECS: u64 = 5;

pub struct ServerConfig {
    pub bind_addr: String,
    pub internal_bind_addr: String,
    pub shutdown_drain: Duration,
}

impl ServerConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let server_port: u16 = env::var("SERVER_PORT")
            .context("SERVER_PORT must be set")?
            .parse()
            .context("SERVER_PORT must be a valid u16")?;
        let internal_port: u16 = env::var("INTERNAL_PORT")
            .context("INTERNAL_PORT must be set")?
            .parse()
            .context("INTERNAL_PORT must be a valid u16")?;
        let drain_secs = match env::var("SHUTDOWN_DRAIN_SECS") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<u64>()
                .context("SHUTDOWN_DRAIN_SECS must be a non-negative integer")?,
            _ => DEFAULT_SHUTDOWN_DRAIN_SECS,
        };

        Ok(Self {
            bind_addr: format!("0.0.0.0:{server_port}"),
            internal_bind_addr: format!("0.0.0.0:{internal_port}"),
            shutdown_drain: Duration::from_secs(drain_secs),
        })
    }
}

/// Runs the public router and the internal (`/healthz`, `/metrics`, and private
/// `/v1/admin/*`) router on two separate listeners concurrently.
/// `internal_bind_addr` is exposed only on the `ClusterIP` `rs-auth-internal`
/// Service in `deploy/k8s/base/rs-auth.yaml` and restricted by `NetworkPolicy`,
/// keeping it off the public internet while reachable in-cluster (e.g. by
/// Prometheus or internal admin tooling).
pub async fn start_servers(
    public_app: Router,
    internal_app: Router,
    config: &ServerConfig,
) -> anyhow::Result<()> {
    let public_listener = TcpListener::bind(&config.bind_addr)
        .await
        .with_context(|| format!("failed to bind public listener on {}", config.bind_addr))?;
    let internal_listener = TcpListener::bind(&config.internal_bind_addr)
        .await
        .with_context(|| {
            format!(
                "failed to bind internal listener on {}",
                config.internal_bind_addr
            )
        })?;

    tracing::info!("Server listening on http://{}", config.bind_addr);

    let (shutdown_tx, mut public_rx) = watch::channel(false);
    let mut internal_rx = shutdown_tx.subscribe();
    let drain = config.shutdown_drain;
    tokio::spawn(async move {
        wait_for_shutdown_signal(drain).await;
        let _ = shutdown_tx.send(true);
    });

    let public_serve = axum::serve(
        public_listener,
        public_app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = public_rx.wait_for(|&stopped| stopped).await;
    });
    let internal_serve = axum::serve(
        internal_listener,
        internal_app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = internal_rx.wait_for(|&stopped| stopped).await;
    });

    let (public_result, internal_result) = tokio::join!(public_serve, internal_serve);
    public_result.context("public HTTP server exited with error")?;
    internal_result.context("internal HTTP server exited with error")?;

    tracing::info!("Server shutdown completed");
    Ok(())
}

async fn wait_for_shutdown_signal(drain_delay: Duration) {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install Ctrl+C signal handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM signal handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {
            tracing::info!("Received Ctrl+C, initiating graceful shutdown...");
        },
        () = terminate => {
            tracing::info!("Received SIGTERM, initiating graceful shutdown...");
        },
    }

    tracing::info!(
        drain_secs = drain_delay.as_secs(),
        "Waiting for endpoint propagation and ongoing requests to complete..."
    );
    if !drain_delay.is_zero() {
        tokio::time::sleep(drain_delay).await;
    }
}
