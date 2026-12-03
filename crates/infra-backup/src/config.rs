use std::env;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio_postgres::Config as TokioPgConfig;

use crate::crypto::BackupEncryptionKey;
use crate::ledger::ErasureLedgerConfig;

pub const BACKUP_DIR_ENV: &str = "BACKUP_DIR";
pub const DEFAULT_BACKUP_DIR: &str = "/var/backups/rs-auth";
pub const BACKUP_ENCRYPTION_KEY_ENV: &str = "BACKUP_ENCRYPTION_KEY";
pub const BACKUP_RETENTION_DAYS_ENV: &str = "BACKUP_RETENTION_DAYS";
pub const DEFAULT_BACKUP_RETENTION_DAYS: u64 = 30;
pub const MAX_BACKUP_RETENTION_DAYS: u64 = 3650;
pub const BACKUP_INTERVAL_HOURS_ENV: &str = "BACKUP_INTERVAL_HOURS";
pub const DEFAULT_BACKUP_INTERVAL_HOURS: u64 = 24;
pub const MAX_BACKUP_INTERVAL_HOURS: u64 = 8760;

const PG_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Resolved PostgreSQL connection parameters shared by `pg_dump`, `pg_restore`,
/// and post-restore tombstone replay.
#[derive(Clone, PartialEq, Eq)]
pub enum PgTarget {
    Url(String),
    Fields {
        host: String,
        port: u16,
        dbname: String,
        user: String,
        password: String,
    },
}

impl std::fmt::Debug for PgTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Url(_) => f.write_str("PgTarget::Url([REDACTED])"),
            Self::Fields {
                host,
                port,
                dbname,
                user,
                ..
            } => f
                .debug_struct("PgTarget::Fields")
                .field("host", host)
                .field("port", port)
                .field("dbname", dbname)
                .field("user", user)
                .field("password", &"[REDACTED]")
                .finish(),
        }
    }
}

impl PgTarget {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|key| env::var(key).ok())
    }

    pub(crate) fn from_lookup<F>(get: F) -> anyhow::Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(url) = get("DATABASE_URL").filter(|v| !v.trim().is_empty()) {
            TokioPgConfig::from_str(&url).context("Failed to parse DATABASE_URL")?;
            return Ok(Self::Url(url));
        }

        let host = get("DB_HOST").context("DB_HOST must be set (or provide DATABASE_URL)")?;
        let port_raw = get("DB_PORT").context("DB_PORT must be set (or provide DATABASE_URL)")?;
        let port: u16 = port_raw.parse().context("DB_PORT must be a valid u16")?;
        let dbname =
            get("POSTGRES_DB").context("POSTGRES_DB must be set (or provide DATABASE_URL)")?;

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

        Ok(Self::Fields {
            host,
            port,
            dbname,
            user,
            password,
        })
    }

    pub fn to_tokio_postgres_config(&self) -> anyhow::Result<TokioPgConfig> {
        match self {
            Self::Url(url) => {
                let mut cfg =
                    TokioPgConfig::from_str(url).context("Failed to parse DATABASE_URL")?;
                if cfg.get_connect_timeout().is_none() {
                    cfg.connect_timeout(PG_CONNECT_TIMEOUT);
                }
                Ok(cfg)
            }
            Self::Fields {
                host,
                port,
                dbname,
                user,
                password,
            } => {
                let mut cfg = TokioPgConfig::new();
                cfg.host(host)
                    .port(*port)
                    .dbname(dbname)
                    .user(user)
                    .password(password)
                    .connect_timeout(PG_CONNECT_TIMEOUT);
                Ok(cfg)
            }
        }
    }
}

/// Configuration for encrypted backup creation, retention pruning, and
/// tombstone-replaying restore.
#[derive(Debug, Clone)]
pub struct BackupConfig {
    pub backup_dir: PathBuf,
    pub ledger_path: PathBuf,
    pub encryption_key: BackupEncryptionKey,
    pub retention_days: u64,
    pub interval: Duration,
    pub pg: PgTarget,
}

impl BackupConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|key| env::var(key).ok())
    }

    pub(crate) fn from_lookup<F>(get: F) -> anyhow::Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let backup_dir_raw = get(BACKUP_DIR_ENV).unwrap_or_else(|| DEFAULT_BACKUP_DIR.to_owned());
        let backup_dir_trimmed = backup_dir_raw.trim();
        if backup_dir_trimmed.is_empty() {
            bail!("{BACKUP_DIR_ENV} must not be empty");
        }
        let backup_dir = PathBuf::from(backup_dir_trimmed);

        let ledger_path = ErasureLedgerConfig::from_lookup(&get)?.path;

        let raw_key = get(BACKUP_ENCRYPTION_KEY_ENV).context(
            "BACKUP_ENCRYPTION_KEY must be set (at least 32 bytes; generate with: openssl rand -base64 32)",
        )?;
        if let Some(jwt_key) = get("JWT_SECRET_KEY").filter(|v| !v.is_empty())
            && raw_key == jwt_key
        {
            bail!("BACKUP_ENCRYPTION_KEY must be independent from JWT_SECRET_KEY");
        }
        let encryption_key = BackupEncryptionKey::new(raw_key)?;

        let retention_days = parse_bounded_u64(
            get(BACKUP_RETENTION_DAYS_ENV),
            BACKUP_RETENTION_DAYS_ENV,
            DEFAULT_BACKUP_RETENTION_DAYS,
            MAX_BACKUP_RETENTION_DAYS,
        )?;
        let interval_hours = parse_bounded_u64(
            get(BACKUP_INTERVAL_HOURS_ENV),
            BACKUP_INTERVAL_HOURS_ENV,
            DEFAULT_BACKUP_INTERVAL_HOURS,
            MAX_BACKUP_INTERVAL_HOURS,
        )?;

        let pg = PgTarget::from_lookup(&get)?;

        Ok(Self {
            backup_dir,
            ledger_path,
            encryption_key,
            retention_days,
            interval: Duration::from_secs(interval_hours.saturating_mul(3600)),
            pg,
        })
    }
}

fn parse_bounded_u64(
    raw: Option<String>,
    name: &str,
    default: u64,
    max: u64,
) -> anyhow::Result<u64> {
    let Some(val) = raw else {
        return Ok(default);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    let parsed: u64 = trimmed
        .parse()
        .with_context(|| format!("{name} must be a positive integer"))?;
    if parsed == 0 || parsed > max {
        bail!("{name} must be between 1 and {max}");
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn base_env() -> HashMap<&'static str, &'static str> {
        HashMap::from([
            ("DB_HOST", "postgres"),
            ("DB_PORT", "5432"),
            ("POSTGRES_DB", "server_db"),
            ("POSTGRES_SUPERUSER", "postgres"),
            ("POSTGRES_SUPERUSER_PASSWORD", "supersecret"),
            ("BACKUP_ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef"),
        ])
    }

    #[test]
    fn backup_config_uses_secure_defaults_and_parses_overrides() {
        let vars = base_env();
        let cfg = BackupConfig::from_lookup(|k| vars.get(k).map(|v| (*v).to_owned())).unwrap();
        assert_eq!(cfg.backup_dir, PathBuf::from(DEFAULT_BACKUP_DIR));
        assert_eq!(cfg.retention_days, 30);
        assert_eq!(cfg.interval, Duration::from_secs(24 * 3600));

        let mut custom = base_env();
        custom.insert("BACKUP_DIR", "/tmp/backups");
        custom.insert("ERASURE_LEDGER_PATH", "/tmp/backups/ledger.ndjson");
        custom.insert("BACKUP_RETENTION_DAYS", "14");
        custom.insert("BACKUP_INTERVAL_HOURS", "6");
        let cfg = BackupConfig::from_lookup(|k| custom.get(k).map(|v| (*v).to_owned())).unwrap();
        assert_eq!(cfg.backup_dir, PathBuf::from("/tmp/backups"));
        assert_eq!(cfg.ledger_path, PathBuf::from("/tmp/backups/ledger.ndjson"));
        assert_eq!(cfg.retention_days, 14);
        assert_eq!(cfg.interval, Duration::from_secs(6 * 3600));
    }

    #[test]
    fn backup_config_fails_closed_when_key_missing_or_short_or_retention_zero() {
        let mut missing_key = base_env();
        missing_key.remove("BACKUP_ENCRYPTION_KEY");
        assert!(
            BackupConfig::from_lookup(|k| missing_key.get(k).map(|v| (*v).to_owned())).is_err()
        );

        let mut short_key = base_env();
        short_key.insert("BACKUP_ENCRYPTION_KEY", "short");
        assert!(BackupConfig::from_lookup(|k| short_key.get(k).map(|v| (*v).to_owned())).is_err());

        let mut zero_retention = base_env();
        zero_retention.insert("BACKUP_RETENTION_DAYS", "0");
        assert!(
            BackupConfig::from_lookup(|k| zero_retention.get(k).map(|v| (*v).to_owned())).is_err()
        );

        let mut huge_retention = base_env();
        huge_retention.insert("BACKUP_RETENTION_DAYS", "999999");
        assert!(
            BackupConfig::from_lookup(|k| huge_retention.get(k).map(|v| (*v).to_owned())).is_err()
        );

        let mut reused_jwt_key = base_env();
        reused_jwt_key.insert("JWT_SECRET_KEY", "0123456789abcdef0123456789abcdef");
        assert!(
            BackupConfig::from_lookup(|k| reused_jwt_key.get(k).map(|v| (*v).to_owned())).is_err()
        );
    }
}
