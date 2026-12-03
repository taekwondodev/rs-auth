use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Context;
use chrono::{DateTime, Utc};
use domain_auth::{DomainError, ErasureLedger};
use domain_shared::UserId;
use rs_repository_utils::{HealthIndicator, HealthStatus, ServiceHealth};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

pub const ERASURE_LEDGER_PATH_ENV: &str = "ERASURE_LEDGER_PATH";
pub const DEFAULT_ERASURE_LEDGER_PATH: &str = "/var/backups/rs-auth/erasure-ledger.ndjson";

/// Configuration for the file-backed zero-PII erasure ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureLedgerConfig {
    pub path: PathBuf,
}

impl ErasureLedgerConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let raw = match std::env::var(ERASURE_LEDGER_PATH_ENV) {
            Ok(val) => val,
            Err(std::env::VarError::NotPresent) => DEFAULT_ERASURE_LEDGER_PATH.to_owned(),
            Err(err) => {
                return Err(anyhow::anyhow!(
                    "Invalid {ERASURE_LEDGER_PATH_ENV} environment variable: {err}"
                ));
            }
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(anyhow::anyhow!(
                "{ERASURE_LEDGER_PATH_ENV} must not be empty"
            ));
        }
        Ok(Self {
            path: PathBuf::from(trimmed),
        })
    }
}

/// Single zero-PII record persisted in the append-only erasure ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureRecord {
    pub user_id: UserId,
    pub deleted_at: DateTime<Utc>,
}

/// Append-only, fsynced NDJSON erasure ledger stored outside PostgreSQL so
/// backup restores replay GDPR Art. 17 deletions without resurrecting erased
/// users.
pub struct FileErasureLedger {
    path: PathBuf,
    write_lock: Arc<Mutex<()>>,
}

impl FileErasureLedger {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn from_config(config: &ErasureLedgerConfig) -> Self {
        Self::new(config.path.clone())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads all active erasure records, deduplicating by `user_id` while
    /// keeping the latest `deleted_at` timestamp. Fails closed on corrupt lines.
    pub async fn read_records(&self) -> anyhow::Result<Vec<ErasureRecord>> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || read_records_sync(&path))
            .await
            .context("erasure ledger reader task panicked")?
    }
}

fn open_append_file(path: &Path) -> anyhow::Result<fs::File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create erasure ledger directory '{}'",
                parent.display()
            )
        })?;
    }

    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .with_context(|| format!("failed to open erasure ledger '{}'", path.display()))
}

fn append_record_sync(path: &Path, record: &ErasureRecord) -> anyhow::Result<()> {
    let existed = path.exists();
    let mut line = serde_json::to_string(record).context("failed to serialize erasure record")?;
    line.push('\n');

    let mut file = open_append_file(path)?;
    file.write_all(line.as_bytes())
        .with_context(|| format!("failed to append to erasure ledger '{}'", path.display()))?;
    file.sync_data()
        .with_context(|| format!("failed to fsync erasure ledger '{}'", path.display()))?;

    if !existed
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn read_records_sync(path: &Path) -> anyhow::Result<Vec<ErasureRecord>> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to open erasure ledger '{}'", path.display()));
        }
    };

    let reader = BufReader::new(file);
    let mut latest_by_user: HashMap<UserId, DateTime<Utc>> = HashMap::new();
    for (idx, line_result) in reader.lines().enumerate() {
        let line = line_result.with_context(|| {
            format!(
                "failed to read line {} of erasure ledger '{}'",
                idx + 1,
                path.display()
            )
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let record: ErasureRecord = serde_json::from_str(trimmed).with_context(|| {
            format!(
                "corrupt JSON on line {} of erasure ledger '{}'",
                idx + 1,
                path.display()
            )
        })?;
        latest_by_user
            .entry(record.user_id)
            .and_modify(|existing| {
                if record.deleted_at > *existing {
                    *existing = record.deleted_at;
                }
            })
            .or_insert(record.deleted_at);
    }

    let mut records: Vec<ErasureRecord> = latest_by_user
        .into_iter()
        .map(|(user_id, deleted_at)| ErasureRecord {
            user_id,
            deleted_at,
        })
        .collect();
    records.sort_by_key(|r| (r.deleted_at, r.user_id.into_inner()));
    Ok(records)
}

impl ErasureLedger for FileErasureLedger {
    async fn record_erasure(
        &self,
        user_id: UserId,
        deleted_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        let _guard = self.write_lock.lock().await;
        let path = self.path.clone();
        let record = ErasureRecord {
            user_id,
            deleted_at,
        };

        let result = tokio::task::spawn_blocking(move || append_record_sync(&path, &record))
            .await
            .map_err(|err| {
                DomainError::Internal(anyhow::anyhow!(
                    "erasure ledger writer task panicked: {err}"
                ))
            })?;

        result.map_err(DomainError::Internal)
    }
}

impl HealthIndicator for FileErasureLedger {
    fn name(&self) -> &'static str {
        "erasure_ledger"
    }

    fn check(&self) -> Pin<Box<dyn Future<Output = ServiceHealth> + Send + '_>> {
        let path = self.path.clone();
        Box::pin(async move {
            let started = Instant::now();
            let probe = tokio::task::spawn_blocking(move || open_append_file(&path).map(|_| ()))
                .await
                .map_err(|err| anyhow::anyhow!("erasure ledger health task panicked: {err}"))
                .and_then(|res| res);
            let elapsed_ms = started.elapsed().as_millis() as u64;

            match probe {
                Ok(()) => ServiceHealth {
                    status: HealthStatus::Healthy,
                    message: "Writable".into(),
                    response_time_ms: Some(elapsed_ms),
                },
                Err(err) => {
                    tracing::error!(error = %err, "erasure_ledger.health_check_failed");
                    ServiceHealth {
                        status: HealthStatus::Unhealthy,
                        message: "Erasure ledger is not writable".into(),
                        response_time_ms: Some(elapsed_ms),
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use uuid::Uuid;

    use super::*;

    fn unique_temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rs-auth-infra-backup-{name}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn missing_ledger_reads_as_empty_and_appends_reload_deduplicated() {
        let dir = unique_temp_dir("dedup");
        let ledger_path = dir.join("nested").join("erasure-ledger.ndjson");
        let ledger = FileErasureLedger::new(&ledger_path);

        assert!(ledger.read_records().await.unwrap().is_empty());

        let u1 = UserId::new(Uuid::new_v4());
        let u2 = UserId::new(Uuid::new_v4());
        let t1 = Utc::now();
        let t2 = t1 + Duration::seconds(5);
        let t3 = t1 + Duration::seconds(10);

        ledger.record_erasure(u1, t1).await.unwrap();
        ledger.record_erasure(u2, t2).await.unwrap();
        ledger.record_erasure(u1, t3).await.unwrap();

        let records = ledger.read_records().await.unwrap();
        assert_eq!(
            records,
            vec![
                ErasureRecord {
                    user_id: u2,
                    deleted_at: t2,
                },
                ErasureRecord {
                    user_id: u1,
                    deleted_at: t3,
                },
            ],
            "duplicate user_ids must deduplicate keeping the latest deleted_at"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn corrupt_ledger_line_fails_closed() {
        let dir = unique_temp_dir("corrupt");
        let ledger_path = dir.join("erasure-ledger.ndjson");
        fs::write(&ledger_path, "not-valid-json\n").unwrap();

        let ledger = FileErasureLedger::new(&ledger_path);
        let err = ledger.read_records().await.unwrap_err();
        assert!(
            err.to_string().contains("corrupt JSON on line 1"),
            "unexpected error: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unwritable_path_returns_error_and_unhealthy_check() {
        let dir = unique_temp_dir("unwritable");
        let blocking_file = dir.join("not-a-dir");
        fs::write(&blocking_file, b"file").unwrap();
        let impossible_path = blocking_file.join("erasure-ledger.ndjson");

        let ledger = FileErasureLedger::new(&impossible_path);
        let err = ledger
            .record_erasure(UserId::new(Uuid::new_v4()), Utc::now())
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::Internal(_)));

        let health = ledger.check().await;
        assert_eq!(health.status, HealthStatus::Unhealthy);

        let writable_ledger = FileErasureLedger::new(dir.join("ok.ndjson"));
        let ok_health = writable_ledger.check().await;
        assert_eq!(ok_health.status, HealthStatus::Healthy);

        let _ = fs::remove_dir_all(&dir);
    }
}
