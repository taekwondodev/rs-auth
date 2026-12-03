use std::collections::HashMap;
use std::env;
use std::fmt::Write as _;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, bail};
use sha2::{Digest, Sha256};
use tokio_postgres::{Client, Config, NoTls, error::SqlState};

/// Fixed 64-bit PostgreSQL session advisory lock key used to serialize
/// concurrent `rs-server migrate` executions across HA replicas.
const MIGRATION_LOCK_KEY: i64 = 7_284_910_531_042_819;
const MIGRATION_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const SET_MIGRATION_LOCK_TIMEOUT: &str = "SET lock_timeout = '30s'";

const CREATE_SCHEMA_MIGRATIONS_TABLE: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INT         PRIMARY KEY,
    name       TEXT        NOT NULL,
    checksum   TEXT        NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migration {
    pub version: i32,
    pub name: &'static str,
    pub sql: &'static str,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub applied: Vec<i32>,
    pub baselined: Vec<i32>,
    pub skipped: Vec<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MigrationAction {
    Skip(i32),
    Baseline(i32),
    Apply(i32),
}

include!(concat!(env!("OUT_DIR"), "/embedded_migrations.rs"));

pub fn embedded_migrations() -> &'static [Migration] {
    MIGRATIONS
}

pub fn checksum(sql: &str) -> String {
    let digest = Sha256::digest(sql.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Resolves PostgreSQL connection config for CLI migrations.
///
/// Precedence:
/// 1. `DATABASE_URL` when set (standard container / orchestrator override).
/// 2. `DB_HOST`, `DB_PORT`, `POSTGRES_DB` with `POSTGRES_SUPERUSER` /
///    `POSTGRES_SUPERUSER_PASSWORD` (DDL credentials from `.env.example`),
///    falling back to `POSTGRES_USER` / `POSTGRES_PASSWORD`.
pub fn migration_pg_config_from_env() -> anyhow::Result<Config> {
    migration_pg_config_from(|key| env::var(key).ok())
}

pub(crate) fn migration_pg_config_from<F>(get: F) -> anyhow::Result<Config>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(url) = get("DATABASE_URL").filter(|v| !v.trim().is_empty()) {
        let mut cfg = Config::from_str(&url).context("Failed to parse DATABASE_URL")?;
        if cfg.get_connect_timeout().is_none() {
            cfg.connect_timeout(MIGRATION_CONNECT_TIMEOUT);
        }
        return Ok(cfg);
    }

    let host = get("DB_HOST").context("DB_HOST must be set (or provide DATABASE_URL)")?;
    let port_raw = get("DB_PORT").context("DB_PORT must be set (or provide DATABASE_URL)")?;
    let port: u16 = port_raw.parse().context("DB_PORT must be a valid u16")?;
    let dbname = get("POSTGRES_DB").context("POSTGRES_DB must be set (or provide DATABASE_URL)")?;

    let superuser = get("POSTGRES_SUPERUSER").filter(|v| !v.trim().is_empty());
    let superuser_pw = get("POSTGRES_SUPERUSER_PASSWORD").filter(|v| !v.trim().is_empty());

    let (user, password) = match (superuser, superuser_pw) {
        (Some(u), Some(p)) => (u, p),
        (Some(_), None) => {
            bail!("POSTGRES_SUPERUSER is set without POSTGRES_SUPERUSER_PASSWORD")
        }
        (None, Some(_)) => {
            bail!("POSTGRES_SUPERUSER_PASSWORD is set without POSTGRES_SUPERUSER")
        }
        (None, None) => (
            get("POSTGRES_USER").context("POSTGRES_SUPERUSER or POSTGRES_USER must be set")?,
            get("POSTGRES_PASSWORD")
                .context("POSTGRES_SUPERUSER_PASSWORD or POSTGRES_PASSWORD must be set")?,
        ),
    };

    let mut cfg = Config::new();
    cfg.host(&host)
        .port(port)
        .dbname(&dbname)
        .user(&user)
        .password(&password)
        .connect_timeout(MIGRATION_CONNECT_TIMEOUT);
    Ok(cfg)
}

/// Computes the ordered migration plan from embedded migrations, the already
/// recorded `(version -> checksum)` rows in `schema_migrations`, and an
/// optional `--baseline <version>` target for adopting pre-existing databases.
pub(crate) fn plan_migrations(
    migrations: &[Migration],
    applied: &HashMap<i32, String>,
    baseline: Option<i32>,
) -> anyhow::Result<Vec<(Migration, String, MigrationAction)>> {
    if let Some(target) = baseline {
        if !migrations.iter().any(|m| m.version == target) {
            bail!("Baseline version V{target} does not match any embedded migration");
        }
        if let Some(max_applied) = applied.keys().copied().max()
            && max_applied > target
        {
            bail!(
                "Cannot baseline at V{target}: database already has migration V{max_applied} applied"
            );
        }
    }

    let mut plan = Vec::with_capacity(migrations.len());
    for &migration in migrations {
        let digest = checksum(migration.sql);
        if let Some(existing_checksum) = applied.get(&migration.version) {
            if existing_checksum != &digest {
                bail!(
                    "Checksum mismatch for already-applied migration V{}__{}: database has {existing_checksum}, binary has {digest}",
                    migration.version,
                    migration.name
                );
            }
            plan.push((migration, digest, MigrationAction::Skip(migration.version)));
        } else if baseline.is_some_and(|target| migration.version <= target) {
            plan.push((
                migration,
                digest,
                MigrationAction::Baseline(migration.version),
            ));
        } else {
            plan.push((migration, digest, MigrationAction::Apply(migration.version)));
        }
    }

    Ok(plan)
}

pub async fn run_migrations_from_env(baseline: Option<i32>) -> anyhow::Result<MigrationReport> {
    let config = migration_pg_config_from_env()?;
    let (mut client, connection) = config
        .connect(NoTls)
        .await
        .context("Failed to connect to PostgreSQL for migrations")?;

    let conn_task = tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::error!(error = %e, "migration.postgres_connection_error");
        }
    });

    let result = run_migrations(&mut client, baseline).await;
    drop(client);
    let _ = conn_task.await;
    result
}

pub async fn run_migrations(
    client: &mut Client,
    baseline: Option<i32>,
) -> anyhow::Result<MigrationReport> {
    run_migrations_slice(client, embedded_migrations(), baseline).await
}

pub async fn run_migrations_slice(
    client: &mut Client,
    migrations: &[Migration],
    baseline: Option<i32>,
) -> anyhow::Result<MigrationReport> {
    client
        .batch_execute(SET_MIGRATION_LOCK_TIMEOUT)
        .await
        .context("Failed to set lock_timeout for migrations")?;

    client
        .execute("SELECT pg_advisory_lock($1)", &[&MIGRATION_LOCK_KEY])
        .await
        .context("Failed to acquire migration advisory lock")?;

    let outcome = apply_migrations_locked(client, migrations, baseline).await;

    if let Err(unlock_err) = client
        .execute("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK_KEY])
        .await
    {
        tracing::warn!(error = %unlock_err, "migration.advisory_unlock_failed");
    }

    outcome
}

async fn apply_migrations_locked(
    client: &mut Client,
    migrations: &[Migration],
    baseline: Option<i32>,
) -> anyhow::Result<MigrationReport> {
    client
        .batch_execute(CREATE_SCHEMA_MIGRATIONS_TABLE)
        .await
        .context("Failed to ensure schema_migrations table exists")?;

    let rows = client
        .query(
            "SELECT version, checksum FROM schema_migrations ORDER BY version",
            &[],
        )
        .await
        .context("Failed to query applied migrations")?;

    let applied_map: HashMap<i32, String> = rows
        .into_iter()
        .map(|row| {
            (
                row.get::<_, i32>("version"),
                row.get::<_, String>("checksum"),
            )
        })
        .collect();

    let was_empty = applied_map.is_empty();
    let plan = plan_migrations(migrations, &applied_map, baseline)?;
    let mut report = MigrationReport::default();

    for (migration, digest, action) in plan {
        match action {
            MigrationAction::Skip(version) => {
                tracing::debug!(version, name = migration.name, "migration.skipped");
                report.skipped.push(version);
            }
            MigrationAction::Baseline(version) => {
                client
                    .execute(
                        "INSERT INTO schema_migrations (version, name, checksum) VALUES ($1, $2, $3)",
                        &[&version, &migration.name, &digest],
                    )
                    .await
                    .with_context(|| format!("Failed to baseline migration V{version}"))?;
                tracing::info!(version, name = migration.name, "migration.baselined");
                report.baselined.push(version);
            }
            MigrationAction::Apply(version) => {
                let tx = client
                    .transaction()
                    .await
                    .with_context(|| format!("Failed to start transaction for V{version}"))?;

                if let Err(err) = tx.batch_execute(migration.sql).await {
                    if was_empty && err.code() == Some(&SqlState::DUPLICATE_TABLE) {
                        return Err(err).with_context(|| {
                            format!(
                                "Failed to execute migration V{version}__{} because tables already exist. \
                                 If this database was initialized before `rs-server migrate`, adopt it with \
                                 `rs-server migrate --baseline <version>`",
                                migration.name
                            )
                        });
                    }
                    return Err(err).with_context(|| {
                        format!("Failed to execute migration V{version}__{}", migration.name)
                    });
                }

                tx.execute(
                    "INSERT INTO schema_migrations (version, name, checksum) VALUES ($1, $2, $3)",
                    &[&version, &migration.name, &digest],
                )
                .await
                .with_context(|| format!("Failed to record migration V{version}"))?;

                tx.commit()
                    .await
                    .with_context(|| format!("Failed to commit migration V{version}"))?;

                tracing::info!(version, name = migration.name, "migration.applied");
                report.applied.push(version);
            }
        }
    }

    Ok(report)
}
