use std::{env, time::Duration};

use deadpool_postgres::{Config, ManagerConfig, Pool, Runtime};
use tokio_postgres::NoTls;

const DEFAULT_DB_MAX_SIZE: usize = 10;
const DEFAULT_DB_CONNECTION_TIMEOUT_SECS: u64 = 10;
const DEFAULT_DB_WAIT_TIMEOUT_SECS: u64 = 30;
const DEFAULT_DB_RECYCLE_TIMEOUT_SECS: u64 = 60;
const DEFAULT_DB_STATEMENT_TIMEOUT_MS: u64 = 10_000;

#[derive(Debug, Clone)]
pub struct DbConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub dbname: String,
    pub max_size: usize,
    pub connection_timeout: Duration,
    pub wait_timeout: Duration,
    pub recycle_timeout: Duration,
    pub statement_timeout_ms: u64,
}

impl DbConfig {
    pub fn from_env() -> Self {
        Self::from_lookup(|key| env::var(key).ok())
    }

    pub(crate) fn from_lookup<F>(get: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let host = get("DB_HOST").expect("DB_HOST must be set");
        let port = get("DB_PORT")
            .expect("DB_PORT must be set")
            .parse()
            .expect("DB_PORT must be a valid u16");
        let user = get("POSTGRES_USER").expect("POSTGRES_USER must be set");
        let password = get("POSTGRES_PASSWORD").expect("POSTGRES_PASSWORD must be set");
        let dbname = get("POSTGRES_DB").expect("POSTGRES_DB must be set");

        let max_size = parse_positive_usize(get("DB_MAX_SIZE"), DEFAULT_DB_MAX_SIZE);
        let connection_timeout = Duration::from_secs(parse_positive_u64(
            get("DB_CONNECTION_TIMEOUT_SECS"),
            DEFAULT_DB_CONNECTION_TIMEOUT_SECS,
        ));
        let wait_timeout = Duration::from_secs(parse_positive_u64(
            get("DB_WAIT_TIMEOUT_SECS"),
            DEFAULT_DB_WAIT_TIMEOUT_SECS,
        ));
        let recycle_timeout = Duration::from_secs(parse_positive_u64(
            get("DB_RECYCLE_TIMEOUT_SECS"),
            DEFAULT_DB_RECYCLE_TIMEOUT_SECS,
        ));
        let statement_timeout_ms = parse_positive_u64(
            get("DB_STATEMENT_TIMEOUT_MS"),
            DEFAULT_DB_STATEMENT_TIMEOUT_MS,
        );

        Self {
            host,
            port,
            user,
            password,
            dbname,
            max_size,
            connection_timeout,
            wait_timeout,
            recycle_timeout,
            statement_timeout_ms,
        }
    }

    pub fn to_deadpool_config(&self) -> Config {
        let mut cfg = Config::new();
        cfg.host = Some(self.host.clone());
        cfg.port = Some(self.port);
        cfg.user = Some(self.user.clone());
        cfg.password = Some(self.password.clone());
        cfg.dbname = Some(self.dbname.clone());
        cfg.options = Some(format!(
            "-c statement_timeout={}",
            self.statement_timeout_ms
        ));

        let mut pool_config = deadpool_postgres::PoolConfig::new(self.max_size);
        pool_config.timeouts.wait = Some(self.wait_timeout);
        pool_config.timeouts.create = Some(self.connection_timeout);
        pool_config.timeouts.recycle = Some(self.recycle_timeout);
        cfg.pool = Some(pool_config);
        cfg.manager = Some(ManagerConfig {
            recycling_method: deadpool_postgres::RecyclingMethod::Fast,
        });
        cfg
    }

    pub fn try_create_pool(&self) -> anyhow::Result<Pool> {
        let config = self.to_deadpool_config();
        config
            .create_pool(Some(Runtime::Tokio1), NoTls)
            .map_err(|err| anyhow::anyhow!("failed to build PostgreSQL pool: {err}"))
    }

    pub fn create_pool(&self) -> Pool {
        self.try_create_pool().unwrap()
    }
}

fn parse_positive_u64(raw: Option<String>, default: u64) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

fn parse_positive_usize(raw: Option<String>, default: usize) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn db_config_applies_statement_timeout_and_env_overrides() {
        let env_map = HashMap::from([
            ("DB_HOST", "postgres"),
            ("DB_PORT", "5432"),
            ("POSTGRES_USER", "server_app"),
            ("POSTGRES_PASSWORD", "pw"),
            ("POSTGRES_DB", "server_db"),
            ("DB_MAX_SIZE", "25"),
            ("DB_WAIT_TIMEOUT_SECS", "5"),
            ("DB_STATEMENT_TIMEOUT_MS", "3000"),
        ]);
        let cfg = DbConfig::from_lookup(|k| env_map.get(k).map(|v| (*v).to_owned()));
        assert_eq!(cfg.max_size, 25);
        assert_eq!(cfg.wait_timeout, Duration::from_secs(5));
        assert_eq!(cfg.statement_timeout_ms, 3000);

        let dp = cfg.to_deadpool_config();
        assert_eq!(dp.options.as_deref(), Some("-c statement_timeout=3000"));
        assert_eq!(dp.pool.unwrap().max_size, 25);
    }
}
