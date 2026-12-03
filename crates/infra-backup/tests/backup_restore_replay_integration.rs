//! Integration tests for encrypted backup archiving, retention pruning, and
//! live PostgreSQL backup/restore with GDPR erasure-ledger replay.

use std::fs;
use std::io::Cursor;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use domain_auth::ErasureLedger;
use domain_shared::UserId;
use infra_backup::{
    BackupConfig, BackupEncryptionKey, FileErasureLedger, PgTarget, decrypt_stream, encrypt_stream,
    format_backup_filename, prune_backups_and_ledger, run_backup_once, run_restore,
};
use uuid::Uuid;

#[tokio::test]
async fn encrypted_archive_and_ledger_pruning_preserve_erasure_invariant() {
    let dir = std::env::temp_dir().join(format!("rs-auth-backup-it-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();

    let key = BackupEncryptionKey::new("integration-backup-key-at-least-32-bytes!").unwrap();
    let ledger = FileErasureLedger::new(dir.join("erasure-ledger.ndjson"));

    let now = Utc::now();
    let old_backup_ts = now - ChronoDuration::days(40);
    let active_backup_ts = now - ChronoDuration::days(5);

    let active_path = dir.join(format_backup_filename(active_backup_ts));
    let old_path = dir.join(format_backup_filename(old_backup_ts));

    let payload = vec![0x7Au8; 150_000];
    let mut active_file = fs::File::create(&active_path).unwrap();
    encrypt_stream(&mut Cursor::new(&payload), &mut active_file, &key).unwrap();
    fs::write(&old_path, b"expired-placeholder").unwrap();

    let expired_tombstone = UserId::new(Uuid::new_v4());
    let active_tombstone = UserId::new(Uuid::new_v4());
    ledger
        .record_erasure(expired_tombstone, now - ChronoDuration::days(32))
        .await
        .unwrap();
    ledger
        .record_erasure(active_tombstone, now - ChronoDuration::days(2))
        .await
        .unwrap();

    let prune = prune_backups_and_ledger(&dir, &ledger, 30, now)
        .await
        .unwrap();
    assert_eq!(prune.pruned_backups, 1);
    assert_eq!(prune.surviving_backups, 1);
    assert_eq!(prune.pruned_ledger_entries, 1);
    assert!(!old_path.exists());
    assert!(active_path.exists());

    let mut decrypted = Vec::new();
    let mut reader = fs::File::open(&active_path).unwrap();
    decrypt_stream(&mut reader, &mut decrypted, &key).unwrap();
    assert_eq!(decrypted, payload);

    let remaining = ledger.read_records().await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].user_id, active_tombstone);

    let _ = fs::remove_dir_all(&dir);
}

/// Live end-to-end backup & restore test against a real PostgreSQL instance
/// (with `pg_dump` and `pg_restore` on `PATH` and `LIVE_DATABASE_URL` set):
/// 1. Inserts two users (living + soon-to-be-erased) with owned rows.
/// 2. Takes an encrypted backup (`run_backup_once`).
/// 3. Deletes the erased user and appends their `UserId` to `FileErasureLedger`.
/// 4. Restores the earlier backup (`run_restore`) which contains BOTH users.
/// 5. Verifies the living user is restored while the erased user and all
///    cascaded rows are permanently absent after automatic ledger replay.
#[tokio::test]
#[ignore = "requires live Postgres via LIVE_DATABASE_URL and pg_dump/pg_restore"]
async fn live_postgres_backup_and_restore_replays_erasure_ledger() {
    let url = std::env::var("LIVE_DATABASE_URL").expect("LIVE_DATABASE_URL must be set");
    let pg = PgTarget::Url(url);
    let dir = std::env::temp_dir().join(format!("rs-auth-live-backup-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();

    let ledger_path = dir.join("erasure-ledger.ndjson");
    let config = BackupConfig {
        backup_dir: dir.clone(),
        ledger_path: ledger_path.clone(),
        encryption_key: BackupEncryptionKey::new("live-test-backup-key-at-least-32-bytes!!")
            .unwrap(),
        retention_days: 30,
        interval: Duration::from_secs(3600),
        pg: pg.clone(),
    };

    let (client, connection) = pg
        .to_tokio_postgres_config()
        .unwrap()
        .connect(tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let living_id = Uuid::new_v4();
    let erased_id = Uuid::new_v4();
    let living_username = format!("living_{}", &living_id.simple().to_string()[..8]);
    let erased_username = format!("erased_{}", &erased_id.simple().to_string()[..8]);

    client
        .execute(
            "INSERT INTO users (id, username, status, is_active) VALUES ($1, $2, 'active', TRUE)",
            &[&living_id, &living_username],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO users (id, username, status, is_active) VALUES ($1, $2, 'active', TRUE)",
            &[&erased_id, &erased_username],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO recovery_state (user_id, attempts) VALUES ($1, 0)",
            &[&erased_id],
        )
        .await
        .unwrap();

    let backup_report = run_backup_once(&config).await.unwrap();
    assert!(backup_report.backup_path.is_file());
    assert!(backup_report.encrypted_bytes > 0);

    let ledger = FileErasureLedger::new(&ledger_path);
    ledger
        .record_erasure(UserId::new(erased_id), Utc::now())
        .await
        .unwrap();
    client
        .execute("DELETE FROM users WHERE id = $1", &[&erased_id])
        .await
        .unwrap();
    drop(client);

    let restore_report = run_restore(&config, &backup_report.backup_path)
        .await
        .unwrap();
    assert_eq!(restore_report.ledger_entries_checked, 1);
    assert_eq!(restore_report.users_erased, 1);

    let (verify_client, verify_conn) = pg
        .to_tokio_postgres_config()
        .unwrap()
        .connect(tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = verify_conn.await;
    });

    let living_exists: bool = verify_client
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)",
            &[&living_id],
        )
        .await
        .unwrap()
        .get(0);
    let erased_exists: bool = verify_client
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)",
            &[&erased_id],
        )
        .await
        .unwrap()
        .get(0);
    let erased_child_exists: bool = verify_client
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM recovery_state WHERE user_id = $1)",
            &[&erased_id],
        )
        .await
        .unwrap()
        .get(0);

    assert!(living_exists, "living user must be restored from backup");
    assert!(
        !erased_exists,
        "GDPR-erased user must NOT resurrect after restore + ledger replay"
    );
    assert!(
        !erased_child_exists,
        "cascaded child rows for GDPR-erased user must NOT resurrect"
    );

    let _ = fs::remove_dir_all(&dir);
}
