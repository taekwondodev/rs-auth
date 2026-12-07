use anyhow::Context;
use jiff::{SignedDuration, Timestamp, civil::DateTime as CivilDateTime, tz::Offset};

use crate::ledger::S3ErasureLedger;
use crate::s3::{DEFAULT_S3_REQUEST_TIMEOUT, S3Client};

pub const BACKUPS_PREFIX: &str = "backups/";
const BACKUP_FILE_PREFIX: &str = "rs-auth-backup-";
const BACKUP_FILE_SUFFIX: &str = ".pgdump.enc";
const BACKUP_TS_FORMAT: &str = "%Y%m%dT%H%M%SZ";

/// Safety margin subtracted from the ledger pruning horizon to protect against
/// dump-window overlaps and clock skew (see ADR-0010).
const HOURS_PER_DAY: i64 = 24;
const LEDGER_PRUNE_SAFETY_MARGIN_HOURS: i64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneReport {
    pub pruned_backups: usize,
    pub surviving_backups: usize,
    pub pruned_ledger_entries: usize,
}

pub fn format_backup_filename(timestamp: Timestamp) -> String {
    format!(
        "{BACKUP_FILE_PREFIX}{}{BACKUP_FILE_SUFFIX}",
        timestamp.strftime(BACKUP_TS_FORMAT)
    )
}

pub fn format_backup_object_key(timestamp: Timestamp) -> String {
    format!("{BACKUPS_PREFIX}{}", format_backup_filename(timestamp))
}

/// Normalizes a user-supplied backup key or bare archive filename into its S3
/// object key under `backups/`.
pub fn normalize_backup_object_key(input: &str) -> String {
    let trimmed = input.trim().trim_start_matches('/');
    if trimmed.starts_with(BACKUPS_PREFIX) {
        trimmed.to_owned()
    } else {
        format!("{BACKUPS_PREFIX}{trimmed}")
    }
}

pub fn parse_backup_filename_timestamp(file_name: &str) -> Option<Timestamp> {
    let bare = file_name.strip_prefix(BACKUPS_PREFIX).unwrap_or(file_name);
    let ts_part = bare
        .strip_prefix(BACKUP_FILE_PREFIX)?
        .strip_suffix(BACKUP_FILE_SUFFIX)?;
    let civil = CivilDateTime::strptime(BACKUP_TS_FORMAT, ts_part).ok()?;
    Offset::UTC.to_timestamp(civil).ok()
}

/// Computes the ledger pruning cutoff from the retention horizon and the oldest
/// surviving backup timestamp:
/// `min(oldest_surviving_backup_ts, now - retention_days) - 1h`.
pub fn compute_ledger_prune_cutoff(
    now: Timestamp,
    retention_days: u64,
    oldest_surviving_backup: Option<Timestamp>,
) -> Timestamp {
    let retention_cutoff = now - SignedDuration::from_hours(retention_days as i64 * HOURS_PER_DAY);
    let anchor = match oldest_surviving_backup {
        Some(oldest) if oldest < retention_cutoff => oldest,
        _ => retention_cutoff,
    };
    anchor - SignedDuration::from_hours(LEDGER_PRUNE_SAFETY_MARGIN_HOURS)
}

/// Enforces the ADR-0010 pruning invariant in S3:
/// 1. Delete expired encrypted backup objects under `backups/` strictly older
///    than `now - retention_days`.
/// 2. Compute the oldest surviving backup timestamp (if any).
/// 3. Prune erasure ledger objects strictly older than
///    `min(oldest_surviving_backup, now - retention_days) - 1h`.
pub async fn prune_backups_and_ledger(
    s3: &S3Client,
    ledger: &S3ErasureLedger,
    retention_days: u64,
    now: Timestamp,
) -> anyhow::Result<PruneReport> {
    let retention_cutoff = now - SignedDuration::from_hours(retention_days as i64 * HOURS_PER_DAY);
    let keys = s3
        .list_objects(BACKUPS_PREFIX, DEFAULT_S3_REQUEST_TIMEOUT)
        .await
        .context("failed to list backup objects in S3")?;

    let mut pruned_backups = 0usize;
    let mut surviving_backups = 0usize;
    let mut oldest_surviving: Option<Timestamp> = None;

    for key in keys {
        let Some(ts) = parse_backup_filename_timestamp(&key) else {
            continue;
        };
        if ts < retention_cutoff {
            s3.delete_object(&key, DEFAULT_S3_REQUEST_TIMEOUT)
                .await
                .with_context(|| format!("failed to delete expired backup object '{key}'"))?;
            pruned_backups += 1;
        } else {
            surviving_backups += 1;
            oldest_surviving = Some(match oldest_surviving {
                Some(current) if current <= ts => current,
                _ => ts,
            });
        }
    }

    let ledger_cutoff = compute_ledger_prune_cutoff(now, retention_days, oldest_surviving);
    let pruned_ledger_entries = ledger.prune_before(ledger_cutoff).await?;

    Ok(PruneReport {
        pruned_backups,
        surviving_backups,
        pruned_ledger_entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_filename_and_key_round_trip_and_ignore_other_objects() {
        let ts: Timestamp = "2026-12-03T02:15:30Z".parse().unwrap();
        let name = format_backup_filename(ts);
        let key = format_backup_object_key(ts);
        assert_eq!(name, "rs-auth-backup-20261203T021530Z.pgdump.enc");
        assert_eq!(key, "backups/rs-auth-backup-20261203T021530Z.pgdump.enc");
        assert_eq!(parse_backup_filename_timestamp(&name), Some(ts));
        assert_eq!(parse_backup_filename_timestamp(&key), Some(ts));
        assert_eq!(normalize_backup_object_key(&name), key);
        assert_eq!(normalize_backup_object_key(&key), key);

        assert_eq!(
            parse_backup_filename_timestamp("erasure-ledger/abc.json"),
            None
        );
        assert_eq!(
            parse_backup_filename_timestamp("backups/rs-auth-backup-badts.pgdump.enc"),
            None
        );
    }

    #[test]
    fn compute_ledger_cutoff_respects_older_surviving_backup() {
        let now: Timestamp = "2026-12-31T12:00:00Z".parse().unwrap();
        let manual_old_backup = now - SignedDuration::from_hours(45 * HOURS_PER_DAY);
        let cutoff = compute_ledger_prune_cutoff(now, 30, Some(manual_old_backup));
        assert_eq!(cutoff, manual_old_backup - SignedDuration::from_hours(1));
    }
}
