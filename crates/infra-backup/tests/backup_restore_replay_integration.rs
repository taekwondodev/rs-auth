//! Integration tests for S3-backed encrypted backup archiving, retention
//! pruning, SigV4 erasure ledger operations, and live PostgreSQL backup/restore
//! with atomic GDPR erasure-ledger replay.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, head};
use domain_auth::ErasureLedger;
use domain_shared::UserId;
use infra_backup::{
    BackupConfig, BackupEncryptionKey, DEFAULT_S3_REQUEST_TIMEOUT, PgTarget, S3Client, S3Config,
    S3ErasureLedger, decrypt_stream, encrypt_stream, format_backup_object_key,
    prune_backups_and_ledger, run_backup_once, run_restore,
};
use jiff::{SignedDuration, Timestamp};
use resilience::{HealthIndicator, HealthStatus};
use serde::Deserialize;
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;

#[derive(Clone, Default)]
struct MockS3State {
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    fail_all: Arc<Mutex<bool>>,
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(rename = "list-type")]
    list_type: Option<String>,
    prefix: Option<String>,
}

fn require_sigv4(headers: &HeaderMap) -> Result<(), StatusCode> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !auth.starts_with("AWS4-HMAC-SHA256 Credential=") || !auth.contains("Signature=") {
        return Err(StatusCode::FORBIDDEN);
    }
    if !headers.contains_key("x-amz-date") || !headers.contains_key("x-amz-content-sha256") {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

async fn head_bucket_handler(State(state): State<MockS3State>, headers: HeaderMap) -> StatusCode {
    if let Err(code) = require_sigv4(&headers) {
        return code;
    }
    if *state.fail_all.lock().unwrap() {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    StatusCode::OK
}

async fn list_bucket_handler(
    State(state): State<MockS3State>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Result<String, StatusCode> {
    require_sigv4(&headers)?;
    if *state.fail_all.lock().unwrap() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if query.list_type.as_deref() != Some("2") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let prefix = query.prefix.unwrap_or_default();
    let objects = state.objects.lock().unwrap();
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>"#,
    );
    for key in objects.keys() {
        if key.starts_with(&prefix) {
            xml.push_str("<Contents><Key>");
            xml.push_str(key);
            xml.push_str("</Key></Contents>");
        }
    }
    xml.push_str("</ListBucketResult>");
    Ok(xml)
}

async fn put_object_handler(
    State(state): State<MockS3State>,
    Path((_, key)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if let Err(code) = require_sigv4(&headers) {
        return code;
    }
    if *state.fail_all.lock().unwrap() {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    state.objects.lock().unwrap().insert(key, body.to_vec());
    StatusCode::OK
}

async fn get_object_handler(
    State(state): State<MockS3State>,
    Path((_, key)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Bytes, StatusCode> {
    require_sigv4(&headers)?;
    if *state.fail_all.lock().unwrap() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    state
        .objects
        .lock()
        .unwrap()
        .get(&key)
        .cloned()
        .map(Bytes::from)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn delete_object_handler(
    State(state): State<MockS3State>,
    Path((_, key)): Path<(String, String)>,
    headers: HeaderMap,
) -> StatusCode {
    if let Err(code) = require_sigv4(&headers) {
        return code;
    }
    if *state.fail_all.lock().unwrap() {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    state.objects.lock().unwrap().remove(&key);
    StatusCode::NO_CONTENT
}

async fn spawn_mock_s3() -> (S3Config, MockS3State) {
    let state = MockS3State::default();
    let app = Router::new()
        .route(
            "/{bucket}",
            head(head_bucket_handler).get(list_bucket_handler),
        )
        .route(
            "/{bucket}/{*key}",
            get(get_object_handler)
                .put(put_object_handler)
                .delete(delete_object_handler),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = S3Config {
        endpoint: Url::parse(&format!("http://{addr}")).unwrap(),
        region: "garage".to_owned(),
        bucket: "rs-auth-backups".to_owned(),
        access_key_id: "GK0123456789abcdef01234567".to_owned(),
        secret_access_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .to_owned(),
        force_path_style: true,
    };
    (cfg, state)
}

#[tokio::test]
async fn s3_encrypted_archive_and_ledger_pruning_preserve_erasure_invariant() {
    let (s3_cfg, state) = spawn_mock_s3().await;
    let s3 = S3Client::new(s3_cfg).unwrap();
    let ledger = S3ErasureLedger::new(s3.clone());
    let key = BackupEncryptionKey::new("integration-backup-key-at-least-32-bytes!").unwrap();

    assert_eq!(ledger.check().await.status, HealthStatus::Healthy);

    let now = Timestamp::now();
    let old_backup_ts = now - SignedDuration::from_hours(40 * 24);
    let active_backup_ts = now - SignedDuration::from_hours(5 * 24);

    let active_key = format_backup_object_key(active_backup_ts);
    let old_key = format_backup_object_key(old_backup_ts);

    let payload = vec![0x7Au8; 150_000];
    let mut encrypted_active = Vec::new();
    encrypt_stream(&mut Cursor::new(&payload), &mut encrypted_active, &key).unwrap();
    s3.put_object(
        &active_key,
        encrypted_active,
        "application/octet-stream",
        DEFAULT_S3_REQUEST_TIMEOUT,
    )
    .await
    .unwrap();
    s3.put_object(
        &old_key,
        b"expired-placeholder".to_vec(),
        "application/octet-stream",
        DEFAULT_S3_REQUEST_TIMEOUT,
    )
    .await
    .unwrap();

    let expired_tombstone = UserId::new(Uuid::new_v4());
    let active_tombstone = UserId::new(Uuid::new_v4());
    ledger
        .record_erasure(expired_tombstone, now - SignedDuration::from_hours(32 * 24))
        .await
        .unwrap();
    ledger
        .record_erasure(active_tombstone, now - SignedDuration::from_hours(2 * 24))
        .await
        .unwrap();
    ledger
        .record_erasure(active_tombstone, now - SignedDuration::from_hours(1))
        .await
        .unwrap();

    let prune = prune_backups_and_ledger(&s3, &ledger, 30, now)
        .await
        .unwrap();
    assert_eq!(prune.pruned_backups, 1);
    assert_eq!(prune.surviving_backups, 1);
    assert_eq!(prune.pruned_ledger_entries, 1);
    assert!(
        s3.get_object(&old_key, DEFAULT_S3_REQUEST_TIMEOUT)
            .await
            .is_err()
    );

    let downloaded = s3
        .get_object(&active_key, DEFAULT_S3_REQUEST_TIMEOUT)
        .await
        .unwrap();
    let mut decrypted = Vec::new();
    decrypt_stream(&mut Cursor::new(&downloaded), &mut decrypted, &key).unwrap();
    assert_eq!(decrypted, payload);

    let streamed_dest =
        std::env::temp_dir().join(format!("rs-auth-stream-test-{}.bin", Uuid::new_v4()));
    let streamed_len = s3
        .get_object_to_file(&active_key, &streamed_dest, DEFAULT_S3_REQUEST_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(streamed_len, downloaded.len() as u64);
    let mut streamed_decrypted = Vec::new();
    let mut streamed_file = std::fs::File::open(&streamed_dest).unwrap();
    decrypt_stream(&mut streamed_file, &mut streamed_decrypted, &key).unwrap();
    assert_eq!(streamed_decrypted, payload);
    let _ = std::fs::remove_file(&streamed_dest);

    let remaining = ledger.read_records().await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].user_id, active_tombstone);

    *state.fail_all.lock().unwrap() = true;
    assert!(
        ledger
            .record_erasure(UserId::new(Uuid::new_v4()), now)
            .await
            .is_err()
    );
    assert_eq!(ledger.check().await.status, HealthStatus::Unhealthy);
}

/// Live end-to-end backup & restore test against a real PostgreSQL instance
/// (with `pg_dump`, `pg_restore`, and `psql` on `PATH` and `LIVE_DATABASE_URL`
/// set) paired with the in-process S3 server:
/// 1. Inserts two users (living + soon-to-be-erased) with owned rows.
/// 2. Takes an encrypted S3 backup (`run_backup_once`).
/// 3. Deletes the erased user and records their `UserId` in `S3ErasureLedger`.
/// 4. Atomically restores the earlier backup (`run_restore`) and replays the
///    GDPR erasure ledger in the same PostgreSQL transaction.
/// 5. Verifies the living user is restored while the erased user and all
///    cascaded rows are permanently absent.
#[tokio::test]
#[ignore = "requires live Postgres via LIVE_DATABASE_URL and pg_dump/pg_restore/psql"]
async fn live_postgres_backup_and_restore_replays_erasure_ledger() {
    let url = std::env::var("LIVE_DATABASE_URL").expect("LIVE_DATABASE_URL must be set");
    let pg = PgTarget::Url(url);
    let (s3_cfg, _) = spawn_mock_s3().await;

    let config = BackupConfig {
        s3: s3_cfg.clone(),
        encryption_key: BackupEncryptionKey::new("live-test-backup-key-at-least-32-bytes!!")
            .unwrap(),
        retention_days: 30,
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
    assert!(backup_report.encrypted_bytes > 0);

    let ledger = S3ErasureLedger::from_config(&s3_cfg).unwrap();
    ledger
        .record_erasure(UserId::new(erased_id), Timestamp::now())
        .await
        .unwrap();
    client
        .execute("DELETE FROM users WHERE id = $1", &[&erased_id])
        .await
        .unwrap();
    drop(client);

    let restore_report = run_restore(&config, &backup_report.backup_key)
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
}
