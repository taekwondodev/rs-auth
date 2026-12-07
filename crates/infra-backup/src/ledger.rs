use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use domain_auth::{DomainError, ErasureLedger};
use domain_shared::UserId;
use jiff::Timestamp;
use resilience::{HealthIndicator, HealthStatus, ServiceHealth};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::s3::{DEFAULT_S3_REQUEST_TIMEOUT, S3Client, S3Config};

pub const ERASURE_LEDGER_PREFIX: &str = "erasure-ledger/";
pub const LEDGER_HEALTH_TIMEOUT: Duration = Duration::from_secs(5);

/// Single zero-PII record persisted in the S3-backed erasure ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureRecord {
    pub user_id: UserId,
    pub deleted_at: Timestamp,
}

/// Stateless, idempotent per-user GDPR erasure ledger backed by a standard
/// S3-compatible object store (`erasure-ledger/<user_id>.json`).
#[derive(Debug, Clone)]
pub struct S3ErasureLedger {
    s3: S3Client,
}

impl S3ErasureLedger {
    pub fn new(s3: S3Client) -> Self {
        Self { s3 }
    }

    pub fn from_config(config: &S3Config) -> anyhow::Result<Self> {
        Ok(Self::new(S3Client::new(config.clone())?))
    }

    pub fn s3(&self) -> &S3Client {
        &self.s3
    }

    /// Formats the deterministic S3 object key for a tombstoned `UserId`.
    pub fn object_key(user_id: UserId) -> String {
        format!("{ERASURE_LEDGER_PREFIX}{}.json", user_id.into_inner())
    }

    /// Lists and parses all active erasure records from S3. Fails closed if any
    /// object under `erasure-ledger/` is unreadable, malformed, or mismatched.
    pub async fn read_records(&self) -> anyhow::Result<Vec<ErasureRecord>> {
        let keys = self
            .s3
            .list_objects(ERASURE_LEDGER_PREFIX, DEFAULT_S3_REQUEST_TIMEOUT)
            .await
            .context("failed to list erasure ledger objects in S3")?;

        let mut records = Vec::new();
        for key in keys {
            if key.ends_with('/') {
                continue;
            }
            let expected_id = parse_record_key_user_id(&key)?;
            let raw = self
                .s3
                .get_object(&key, DEFAULT_S3_REQUEST_TIMEOUT)
                .await
                .with_context(|| format!("failed to fetch erasure ledger object '{key}'"))?;
            let record: ErasureRecord = serde_json::from_slice(&raw)
                .with_context(|| format!("malformed erasure ledger object '{key}'"))?;
            if record.user_id != expected_id {
                bail!(
                    "erasure ledger object '{key}' user_id mismatch: payload has {}",
                    record.user_id.into_inner()
                );
            }
            records.push(record);
        }

        records.sort_by_key(|r| (r.deleted_at, r.user_id.into_inner()));
        Ok(records)
    }

    /// Deletes ledger objects strictly older than `cutoff`, returning the
    /// number of removed entries.
    pub async fn prune_before(&self, cutoff: Timestamp) -> anyhow::Result<usize> {
        let records = self.read_records().await?;
        let mut pruned = 0usize;
        for record in records {
            if record.deleted_at < cutoff {
                let key = Self::object_key(record.user_id);
                self.s3
                    .delete_object(&key, DEFAULT_S3_REQUEST_TIMEOUT)
                    .await
                    .with_context(|| format!("failed to prune erasure ledger object '{key}'"))?;
                pruned += 1;
            }
        }
        Ok(pruned)
    }
}

fn parse_record_key_user_id(key: &str) -> anyhow::Result<UserId> {
    let Some(stem) = key
        .strip_prefix(ERASURE_LEDGER_PREFIX)
        .and_then(|rest| rest.strip_suffix(".json"))
    else {
        bail!("unexpected object key under erasure ledger prefix: '{key}'");
    };
    let uuid = Uuid::parse_str(stem)
        .with_context(|| format!("invalid UUID in erasure ledger key '{key}'"))?;
    Ok(UserId::new(uuid))
}

impl ErasureLedger for S3ErasureLedger {
    async fn record_erasure(
        &self,
        user_id: UserId,
        deleted_at: Timestamp,
    ) -> Result<(), DomainError> {
        let record = ErasureRecord {
            user_id,
            deleted_at,
        };
        let payload = serde_json::to_vec(&record)
            .map_err(|err| DomainError::Internal(anyhow::Error::new(err)))?;
        let key = Self::object_key(user_id);
        self.s3
            .put_object(
                &key,
                payload,
                "application/json",
                DEFAULT_S3_REQUEST_TIMEOUT,
            )
            .await
            .map_err(|err| {
                tracing::error!(
                    user_id = %user_id.into_inner(),
                    error = %err,
                    "erasure_ledger.write_failed"
                );
                DomainError::ServiceUnavailable("erasure ledger unavailable".to_owned())
            })
    }
}

impl HealthIndicator for S3ErasureLedger {
    fn name(&self) -> &'static str {
        "erasure_ledger"
    }

    fn is_critical(&self) -> bool {
        false
    }

    fn check(&self) -> Pin<Box<dyn Future<Output = ServiceHealth> + Send + '_>> {
        Box::pin(async move {
            let start = Instant::now();
            let result = self.s3.head_bucket(LEDGER_HEALTH_TIMEOUT).await;
            let elapsed_ms = start.elapsed().as_millis() as u64;

            match result {
                Ok(()) => ServiceHealth {
                    status: HealthStatus::Healthy,
                    message: "S3 bucket reachable".into(),
                    response_time_ms: Some(elapsed_ms),
                },
                Err(err) => {
                    tracing::error!(error = %err, "erasure_ledger.health_check_failed");
                    ServiceHealth {
                        status: HealthStatus::Unhealthy,
                        message: "S3 erasure ledger unreachable".into(),
                        response_time_ms: Some(elapsed_ms),
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_key_round_trips_user_id_and_rejects_malformed_keys() {
        let uid = UserId::new(Uuid::new_v4());
        let key = S3ErasureLedger::object_key(uid);
        assert_eq!(parse_record_key_user_id(&key).unwrap(), uid);
        assert!(parse_record_key_user_id("erasure-ledger/not-a-uuid.json").is_err());
        assert!(parse_record_key_user_id("other/file.json").is_err());
    }
}
