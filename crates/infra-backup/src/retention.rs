use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context;
use chrono::{DateTime, Duration, NaiveDateTime, Utc};

use crate::ledger::FileErasureLedger;

const BACKUP_FILE_PREFIX: &str = "rs-auth-backup-";
const BACKUP_FILE_SUFFIX: &str = ".pgdump.enc";
const BACKUP_TS_FORMAT: &str = "%Y%m%dT%H%M%SZ";

/// Safety margin subtracted from the ledger pruning horizon to protect against
/// dump-window overlaps and clock skew (see ADR-0010).
const LEDGER_PRUNE_SAFETY_MARGIN_HOURS: i64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneReport {
    pub pruned_backups: usize,
    pub surviving_backups: usize,
    pub pruned_ledger_entries: usize,
}

pub fn format_backup_filename(timestamp: DateTime<Utc>) -> String {
    format!(
        "{BACKUP_FILE_PREFIX}{}{BACKUP_FILE_SUFFIX}",
        timestamp.format(BACKUP_TS_FORMAT)
    )
}

pub fn parse_backup_filename_timestamp(file_name: &str) -> Option<DateTime<Utc>> {
    let ts_part = file_name
        .strip_prefix(BACKUP_FILE_PREFIX)?
        .strip_suffix(BACKUP_FILE_SUFFIX)?;
    let naive = NaiveDateTime::parse_from_str(ts_part, BACKUP_TS_FORMAT).ok()?;
    Some(DateTime::from_naive_utc_and_offset(naive, Utc))
}

/// Computes the ledger pruning cutoff from the retention horizon and the oldest
/// surviving backup timestamp:
/// `min(oldest_surviving_backup_ts, now - retention_days) - 1h`.
pub fn compute_ledger_prune_cutoff(
    now: DateTime<Utc>,
    retention_days: u64,
    oldest_surviving_backup: Option<DateTime<Utc>>,
) -> DateTime<Utc> {
    let retention_cutoff = now - Duration::days(retention_days as i64);
    let anchor = match oldest_surviving_backup {
        Some(oldest) if oldest < retention_cutoff => oldest,
        _ => retention_cutoff,
    };
    anchor - Duration::hours(LEDGER_PRUNE_SAFETY_MARGIN_HOURS)
}

/// Enforces the ADR-0010 pruning invariant:
/// 1. Delete expired encrypted backup files strictly older than `now - retention_days`.
/// 2. Compute the oldest surviving backup timestamp (if any).
/// 3. Prune erasure ledger entries strictly older than
///    `min(oldest_surviving_backup, now - retention_days) - 1h`.
pub async fn prune_backups_and_ledger(
    backup_dir: &Path,
    ledger: &FileErasureLedger,
    retention_days: u64,
    now: DateTime<Utc>,
) -> anyhow::Result<PruneReport> {
    let dir = backup_dir.to_path_buf();
    let retention_cutoff = now - Duration::days(retention_days as i64);

    let (pruned_backups, surviving_backups, oldest_surviving) =
        tokio::task::spawn_blocking(move || prune_backup_files_sync(&dir, retention_cutoff))
            .await
            .context("backup pruning task panicked")??;

    let ledger_cutoff = compute_ledger_prune_cutoff(now, retention_days, oldest_surviving);
    let pruned_ledger_entries = ledger.prune_before(ledger_cutoff).await?;

    Ok(PruneReport {
        pruned_backups,
        surviving_backups,
        pruned_ledger_entries,
    })
}

fn prune_backup_files_sync(
    backup_dir: &Path,
    retention_cutoff: DateTime<Utc>,
) -> anyhow::Result<(usize, usize, Option<DateTime<Utc>>)> {
    let entries = match fs::read_dir(backup_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0, None)),
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to list backup directory '{}'", backup_dir.display())
            });
        }
    };

    let mut backups: Vec<(PathBuf, DateTime<Utc>)> = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "failed reading entry in backup directory '{}'",
                backup_dir.display()
            )
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(ts) = parse_backup_filename_timestamp(name) {
            backups.push((path, ts));
        }
    }

    let mut pruned = 0usize;
    let mut surviving = 0usize;
    let mut oldest_surviving: Option<DateTime<Utc>> = None;

    for (path, ts) in backups {
        if ts < retention_cutoff {
            fs::remove_file(&path)
                .with_context(|| format!("failed to delete expired backup '{}'", path.display()))?;
            pruned += 1;
        } else {
            surviving += 1;
            oldest_surviving = Some(match oldest_surviving {
                Some(current) if current <= ts => current,
                _ => ts,
            });
        }
    }

    Ok((pruned, surviving, oldest_surviving))
}

#[cfg(test)]
mod tests {
    use domain_auth::ErasureLedger;
    use domain_shared::UserId;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn backup_filename_timestamp_round_trips_and_ignores_other_files() {
        let ts = DateTime::parse_from_rfc3339("2026-12-03T02:15:30Z")
            .unwrap()
            .with_timezone(&Utc);
        let name = format_backup_filename(ts);
        assert_eq!(name, "rs-auth-backup-20261203T021530Z.pgdump.enc");
        assert_eq!(parse_backup_filename_timestamp(&name), Some(ts));

        assert_eq!(
            parse_backup_filename_timestamp("erasure-ledger.ndjson"),
            None
        );
        assert_eq!(
            parse_backup_filename_timestamp(".rs-auth-backup-20261203T021530Z.pgdump.enc.tmp"),
            None
        );
        assert_eq!(
            parse_backup_filename_timestamp("rs-auth-backup-badts.pgdump.enc"),
            None
        );
    }

    #[tokio::test]
    async fn prune_deletes_expired_backups_first_and_preserves_tombstones_within_safety_margin() {
        let dir = std::env::temp_dir().join(format!("rs-auth-prune-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let now = DateTime::parse_from_rfc3339("2026-12-31T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let expired_backup_ts = now - Duration::days(35);
        let surviving_backup_ts = now - Duration::days(10);

        let expired_path = dir.join(format_backup_filename(expired_backup_ts));
        let surviving_path = dir.join(format_backup_filename(surviving_backup_ts));
        fs::write(&expired_path, b"old").unwrap();
        fs::write(&surviving_path, b"fresh").unwrap();

        let ledger = FileErasureLedger::new(dir.join("erasure-ledger.ndjson"));
        let ancient_user = UserId::new(Uuid::new_v4());
        let safety_margin_user = UserId::new(Uuid::new_v4());
        let recent_user = UserId::new(Uuid::new_v4());

        ledger
            .record_erasure(ancient_user, now - Duration::days(31))
            .await
            .unwrap();
        ledger
            .record_erasure(
                safety_margin_user,
                now - Duration::days(30) - Duration::minutes(30),
            )
            .await
            .unwrap();
        ledger
            .record_erasure(recent_user, now - Duration::days(5))
            .await
            .unwrap();

        let report = prune_backups_and_ledger(&dir, &ledger, 30, now)
            .await
            .unwrap();
        assert_eq!(report.pruned_backups, 1);
        assert_eq!(report.surviving_backups, 1);
        assert_eq!(report.pruned_ledger_entries, 1);
        assert!(!expired_path.exists());
        assert!(surviving_path.exists());

        let remaining_ids: Vec<UserId> = ledger
            .read_records()
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.user_id)
            .collect();
        assert_eq!(remaining_ids, vec![safety_margin_user, recent_user]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compute_ledger_cutoff_respects_older_surviving_backup() {
        let now = DateTime::parse_from_rfc3339("2026-12-31T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let manual_old_backup = now - Duration::days(45);
        let cutoff = compute_ledger_prune_cutoff(now, 30, Some(manual_old_backup));
        assert_eq!(cutoff, manual_old_backup - Duration::hours(1));
    }
}
