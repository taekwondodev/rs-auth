use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, bail};
use chrono::Utc;
use tokio_postgres::NoTls;
use uuid::Uuid;

use crate::config::{BackupConfig, PgTarget};
use crate::crypto::{BackupEncryptionKey, decrypt_stream, encrypt_stream};
use crate::ledger::FileErasureLedger;
use crate::retention::{format_backup_filename, prune_backups_and_ledger};

const REPLAY_ERASURES_SQL: &str = "DELETE FROM users WHERE id = ANY($1);";

#[derive(Debug, Clone)]
pub struct BackupReport {
    pub backup_path: PathBuf,
    pub encrypted_bytes: u64,
    pub pruned_backups: usize,
    pub surviving_backups: usize,
    pub pruned_ledger_entries: usize,
}

#[derive(Debug, Clone)]
pub struct RestoreReport {
    pub backup_path: PathBuf,
    pub decrypted_bytes: u64,
    pub ledger_entries_checked: usize,
    pub users_erased: u64,
}

fn configure_pg_command(cmd: &mut Command, pg: &PgTarget) {
    match pg {
        PgTarget::Url(url) => {
            cmd.arg(format!("--dbname={url}"));
        }
        PgTarget::Fields {
            host,
            port,
            dbname,
            user,
            password,
        } => {
            cmd.arg("-h")
                .arg(host)
                .arg("-p")
                .arg(port.to_string())
                .arg("-U")
                .arg(user)
                .arg("-d")
                .arg(dbname)
                .env("PGPASSWORD", password);
        }
    }
}

fn run_pg_dump_encrypted_sync(
    pg: &PgTarget,
    backup_dir: &Path,
    encryption_key: &BackupEncryptionKey,
    final_filename: &str,
) -> anyhow::Result<(PathBuf, u64)> {
    fs::create_dir_all(backup_dir).with_context(|| {
        format!(
            "failed to create backup directory '{}'",
            backup_dir.display()
        )
    })?;

    let final_path = backup_dir.join(final_filename);
    let tmp_path = backup_dir.join(format!(".{final_filename}.{}.tmp", Uuid::new_v4()));

    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut tmp_file = options
        .open(&tmp_path)
        .with_context(|| format!("failed to open temp backup '{}'", tmp_path.display()))?;

    let mut cmd = Command::new("pg_dump");
    cmd.args(["--format=custom", "--no-owner", "--no-privileges"]);
    configure_pg_command(&mut cmd, pg);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed to spawn pg_dump (is postgresql-client installed?)")?;
    let mut child_stdout = child
        .stdout
        .take()
        .context("pg_dump stdout pipe unavailable")?;
    let mut child_stderr = child
        .stderr
        .take()
        .context("pg_dump stderr pipe unavailable")?;

    let stderr_handle = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = child_stderr.read_to_string(&mut buf);
        buf
    });

    let encrypt_result = encrypt_stream(&mut child_stdout, &mut tmp_file, encryption_key);
    drop(child_stdout);
    if encrypt_result.is_err() {
        let _ = child.kill();
    }
    let status_result = child.wait().context("failed waiting for pg_dump");
    let stderr_text = stderr_handle.join().unwrap_or_default();

    let encrypted_bytes = match (encrypt_result, status_result) {
        (Ok(bytes), Ok(status)) if status.success() => bytes,
        (Err(enc_err), Ok(status)) if !status.success() => {
            let _ = fs::remove_file(&tmp_path);
            bail!(
                "pg_dump exited with {status} (stderr: {}); stream error: {enc_err:#}",
                stderr_text.trim()
            );
        }
        (Err(enc_err), _) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(enc_err);
        }
        (Ok(_), Ok(status)) => {
            let _ = fs::remove_file(&tmp_path);
            bail!("pg_dump exited with {status}: {}", stderr_text.trim());
        }
        (Ok(_), Err(wait_err)) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(wait_err);
        }
    };

    tmp_file
        .sync_all()
        .with_context(|| format!("failed to fsync temp backup '{}'", tmp_path.display()))?;
    drop(tmp_file);

    fs::rename(&tmp_path, &final_path).with_context(|| {
        format!(
            "failed to commit backup archive '{}' -> '{}'",
            tmp_path.display(),
            final_path.display()
        )
    })?;
    if let Ok(dir) = fs::File::open(backup_dir) {
        let _ = dir.sync_all();
    }

    Ok((final_path, encrypted_bytes))
}

fn run_pg_restore_decrypted_sync(
    pg: &PgTarget,
    backup_file: &Path,
    encryption_key: &BackupEncryptionKey,
) -> anyhow::Result<u64> {
    let mut verify_file = fs::File::open(backup_file)
        .with_context(|| format!("failed to open backup archive '{}'", backup_file.display()))?;
    decrypt_stream(&mut verify_file, &mut std::io::sink(), encryption_key).context(
        "backup archive integrity verification failed before restore; database untouched",
    )?;
    drop(verify_file);

    let mut input_file = fs::File::open(backup_file)
        .with_context(|| format!("failed to open backup archive '{}'", backup_file.display()))?;

    let mut cmd = Command::new("pg_restore");
    cmd.args([
        "--clean",
        "--if-exists",
        "--no-owner",
        "--no-privileges",
        "--single-transaction",
        "--exit-on-error",
    ]);
    configure_pg_command(&mut cmd, pg);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed to spawn pg_restore (is postgresql-client installed?)")?;
    let mut child_stdin = child
        .stdin
        .take()
        .context("pg_restore stdin pipe unavailable")?;
    let mut child_stderr = child
        .stderr
        .take()
        .context("pg_restore stderr pipe unavailable")?;

    let stderr_handle = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = child_stderr.read_to_string(&mut buf);
        buf
    });

    let decrypt_result = decrypt_stream(&mut input_file, &mut child_stdin, encryption_key);
    drop(child_stdin);
    if decrypt_result.is_err() {
        let _ = child.kill();
    }

    let status_result = child.wait().context("failed waiting for pg_restore");
    let stderr_text = stderr_handle.join().unwrap_or_default();

    match (decrypt_result, status_result) {
        (Ok(bytes), Ok(status)) if status.success() => Ok(bytes),
        (Err(dec_err), Ok(status)) if !status.success() => {
            bail!(
                "pg_restore exited with {status} (stderr: {}); stream error: {dec_err:#}",
                stderr_text.trim()
            );
        }
        (Err(dec_err), _) => {
            bail!("backup stream error during restore (pg_restore terminated): {dec_err:#}");
        }
        (Ok(_), Ok(status)) => {
            bail!("pg_restore exited with {status}: {}", stderr_text.trim());
        }
        (Ok(_), Err(wait_err)) => Err(wait_err),
    }
}

/// Executes a single encrypted PostgreSQL backup followed by retention pruning
/// of expired archives and eligible erasure-ledger entries.
pub async fn run_backup_once(config: &BackupConfig) -> anyhow::Result<BackupReport> {
    let now = Utc::now();
    let filename = format_backup_filename(now);
    let pg = config.pg.clone();
    let backup_dir = config.backup_dir.clone();
    let key = config.encryption_key.clone();

    let (backup_path, encrypted_bytes) = tokio::task::spawn_blocking(move || {
        run_pg_dump_encrypted_sync(&pg, &backup_dir, &key, &filename)
    })
    .await
    .context("backup worker task panicked")??;

    let ledger = FileErasureLedger::new(&config.ledger_path);
    let prune =
        prune_backups_and_ledger(&config.backup_dir, &ledger, config.retention_days, now).await?;

    Ok(BackupReport {
        backup_path,
        encrypted_bytes,
        pruned_backups: prune.pruned_backups,
        surviving_backups: prune.surviving_backups,
        pruned_ledger_entries: prune.pruned_ledger_entries,
    })
}

/// Runs scheduled encrypted backups on `config.interval` (executing one
/// immediately on startup) until `SIGTERM` or `SIGINT` is received.
pub async fn run_backup_daemon(config: &BackupConfig) -> anyhow::Result<()> {
    tracing::info!(
        backup_dir = %config.backup_dir.display(),
        ledger_path = %config.ledger_path.display(),
        retention_days = config.retention_days,
        interval_secs = config.interval.as_secs(),
        "backup.daemon_started"
    );

    let mut ticker = tokio::time::interval(config.interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("backup.daemon_shutdown");
                return Ok(());
            }
            _ = ticker.tick() => {
                match run_backup_once(config).await {
                    Ok(report) => {
                        tracing::info!(
                            backup_path = %report.backup_path.display(),
                            encrypted_bytes = report.encrypted_bytes,
                            pruned_backups = report.pruned_backups,
                            surviving_backups = report.surviving_backups,
                            pruned_ledger_entries = report.pruned_ledger_entries,
                            "backup.completed"
                        );
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "backup.cycle_failed");
                    }
                }
            }
        }
    }
}

/// Decrypts `backup_file`, restores it into PostgreSQL in a single transaction,
/// and replays every active `user_id` from the erasure ledger so GDPR-erased
/// users can never resurrect from older backups.
pub async fn run_restore(
    config: &BackupConfig,
    backup_file: &Path,
) -> anyhow::Result<RestoreReport> {
    if !backup_file.is_file() {
        bail!("backup archive '{}' does not exist", backup_file.display());
    }

    let ledger = FileErasureLedger::new(&config.ledger_path);
    let erasure_records = ledger
        .read_records()
        .await
        .context("failed to read erasure ledger before restore")?;

    let pg = config.pg.clone();
    let archive_path = backup_file.to_path_buf();
    let key = config.encryption_key.clone();

    let decrypted_bytes = tokio::task::spawn_blocking(move || {
        run_pg_restore_decrypted_sync(&pg, &archive_path, &key)
    })
    .await
    .context("restore worker task panicked")??;

    let user_ids: Vec<Uuid> = erasure_records
        .iter()
        .map(|r| r.user_id.into_inner())
        .collect();
    let ledger_entries_checked = user_ids.len();

    let users_erased = if user_ids.is_empty() {
        0
    } else {
        replay_erasure_ledger(&config.pg, &user_ids).await?
    };

    Ok(RestoreReport {
        backup_path: backup_file.to_path_buf(),
        decrypted_bytes,
        ledger_entries_checked,
        users_erased,
    })
}

/// Connects to PostgreSQL and executes `DELETE FROM users WHERE id = ANY($1)`
/// so foreign-key `ON DELETE CASCADE` removes all owned credentials, recovery
/// codes/state, and app access grants for every tombstoned `user_id`.
pub async fn replay_erasure_ledger(pg: &PgTarget, user_ids: &[Uuid]) -> anyhow::Result<u64> {
    if user_ids.is_empty() {
        return Ok(0);
    }

    let pg_cfg = pg.to_tokio_postgres_config()?;
    let (client, connection) = pg_cfg
        .connect(NoTls)
        .await
        .context("failed to connect to PostgreSQL for erasure-ledger replay")?;
    let conn_task = tokio::spawn(async move {
        if let Err(err) = connection.await {
            tracing::error!(error = %err, "restore.pg_connection_error");
        }
    });

    let deleted = client
        .execute(REPLAY_ERASURES_SQL, &[&user_ids])
        .await
        .context("failed to replay erasure ledger against restored database")?;

    drop(client);
    let _ = conn_task.await;
    Ok(deleted)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
