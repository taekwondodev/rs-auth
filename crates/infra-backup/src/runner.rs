use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, bail};
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::config::{BackupConfig, PgTarget};
use crate::crypto::{BackupEncryptionKey, decrypt_stream, encrypt_stream};
use crate::ledger::S3ErasureLedger;
use crate::retention::{
    format_backup_object_key, normalize_backup_object_key, prune_backups_and_ledger,
};
use crate::s3::{DEFAULT_S3_TRANSFER_TIMEOUT, S3Client};

#[derive(Debug, Clone)]
pub struct BackupReport {
    pub backup_key: String,
    pub encrypted_bytes: u64,
    pub pruned_backups: usize,
    pub surviving_backups: usize,
    pub pruned_ledger_entries: usize,
}

#[derive(Debug, Clone)]
pub struct RestoreReport {
    pub backup_key: String,
    pub decrypted_bytes: u64,
    pub ledger_entries_checked: usize,
    pub users_erased: u64,
}

struct Sha256Writer<W> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> Sha256Writer<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finish_hex(self) -> String {
        let digest = self.hasher.finalize();
        let mut out = String::with_capacity(64);
        for byte in digest {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

impl<W: Write> Write for Sha256Writer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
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

fn create_private_temp_path(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!(".rs-auth-{prefix}-{}.tmp", Uuid::new_v4()))
}

fn open_private_write_file(path: &Path) -> anyhow::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .with_context(|| format!("failed to open temp file '{}'", path.display()))
}

struct EncryptedDumpFile {
    path: PathBuf,
    encrypted_bytes: u64,
    sha256_hex: String,
}

fn run_pg_dump_encrypted_to_file_sync(
    pg: &PgTarget,
    encryption_key: &BackupEncryptionKey,
) -> anyhow::Result<EncryptedDumpFile> {
    let tmp_path = create_private_temp_path("backup");
    let tmp_file = open_private_write_file(&tmp_path)?;
    let mut hashing_writer = Sha256Writer::new(tmp_file);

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

    let encrypt_result = encrypt_stream(&mut child_stdout, &mut hashing_writer, encryption_key);
    drop(child_stdout);
    if encrypt_result.is_err() {
        let _ = child.kill();
    }
    let status_result = child.wait().context("failed waiting for pg_dump");
    let stderr_text = stderr_handle.join().unwrap_or_default();

    let encrypted_bytes = match (encrypt_result, status_result) {
        (Ok(bytes), Ok(status)) if status.success() => bytes,
        (Err(enc_err), Ok(status)) if !status.success() => {
            drop(hashing_writer);
            let _ = fs::remove_file(&tmp_path);
            bail!(
                "pg_dump exited with {status} (stderr: {}); stream error: {enc_err:#}",
                stderr_text.trim()
            );
        }
        (Err(enc_err), _) => {
            drop(hashing_writer);
            let _ = fs::remove_file(&tmp_path);
            return Err(enc_err);
        }
        (Ok(_), Ok(status)) => {
            drop(hashing_writer);
            let _ = fs::remove_file(&tmp_path);
            bail!("pg_dump exited with {status}: {}", stderr_text.trim());
        }
        (Ok(_), Err(wait_err)) => {
            drop(hashing_writer);
            let _ = fs::remove_file(&tmp_path);
            return Err(wait_err);
        }
    };

    hashing_writer
        .flush()
        .with_context(|| format!("failed flushing temp archive '{}'", tmp_path.display()))?;
    let sha256_hex = hashing_writer.finish_hex();

    Ok(EncryptedDumpFile {
        path: tmp_path,
        encrypted_bytes,
        sha256_hex,
    })
}

/// Formats the deterministic atomic GDPR erasure replay statement appended to
/// the explicit `BEGIN; ... COMMIT;` `psql` restore stream.
pub(crate) fn build_atomic_erasure_replay_sql(user_ids: &[Uuid]) -> String {
    if user_ids.is_empty() {
        return String::new();
    }
    let mut sql = String::from("\nWITH erased AS (DELETE FROM public.users WHERE id = ANY(ARRAY[");
    for (idx, uid) in user_ids.iter().enumerate() {
        if idx > 0 {
            sql.push(',');
        }
        sql.push('\'');
        sql.push_str(&uid.hyphenated().to_string());
        sql.push('\'');
    }
    sql.push_str("]::uuid[]) RETURNING 1) SELECT COUNT(*) AS rs_auth_erased_count FROM erased;\n");
    sql
}

fn parse_erased_count_from_psql_stdout(stdout: &str) -> anyhow::Result<u64> {
    let last_non_empty = stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .context("psql restore output did not contain erasure replay count")?;
    last_non_empty
        .parse::<u64>()
        .with_context(|| format!("unexpected erasure replay count from psql: '{last_non_empty}'"))
}

/// Decrypts `archive_path` from disk twice without buffering the full archive
/// in RAM: first to `io::sink()` to verify AEAD integrity before touching
/// PostgreSQL, then through `pg_restore -f -` piped into an explicit
/// `BEGIN; ... COMMIT;` `psql` session. `COMMIT;` is emitted only after both
/// decryption and `pg_restore` exit with status 0 so a truncated or failed
/// restore can never auto-commit on EOF.
fn run_pg_restore_atomic_from_file_sync(
    pg: &PgTarget,
    archive_path: &Path,
    encryption_key: &BackupEncryptionKey,
    erased_user_ids: &[Uuid],
) -> anyhow::Result<(u64, u64)> {
    let mut verify_file = fs::File::open(archive_path)
        .with_context(|| format!("failed to open archive '{}'", archive_path.display()))?;
    decrypt_stream(&mut verify_file, &mut io::sink(), encryption_key).context(
        "backup archive integrity verification failed before restore; database untouched",
    )?;
    drop(verify_file);

    let mut input_file = fs::File::open(archive_path)
        .with_context(|| format!("failed to open archive '{}'", archive_path.display()))?;

    let mut pg_restore = Command::new("pg_restore");
    pg_restore
        .args([
            "--clean",
            "--if-exists",
            "--no-owner",
            "--no-privileges",
            "-f",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut restore_child = pg_restore
        .spawn()
        .context("failed to spawn pg_restore (is postgresql-client installed?)")?;
    let mut restore_stdin = restore_child
        .stdin
        .take()
        .context("pg_restore stdin pipe unavailable")?;
    let mut restore_stdout = restore_child
        .stdout
        .take()
        .context("pg_restore stdout pipe unavailable")?;
    let mut restore_stderr = restore_child
        .stderr
        .take()
        .context("pg_restore stderr pipe unavailable")?;

    let mut psql = Command::new("psql");
    psql.args([
        "--no-psqlrc",
        "--quiet",
        "--tuples-only",
        "--no-align",
        "--set",
        "ON_ERROR_STOP=1",
    ]);
    configure_pg_command(&mut psql, pg);
    psql.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut psql_child = psql
        .spawn()
        .context("failed to spawn psql (is postgresql-client installed?)")?;
    let mut psql_stdin = psql_child
        .stdin
        .take()
        .context("psql stdin pipe unavailable")?;
    let mut psql_stdout = psql_child
        .stdout
        .take()
        .context("psql stdout pipe unavailable")?;
    let mut psql_stderr = psql_child
        .stderr
        .take()
        .context("psql stderr pipe unavailable")?;

    let restore_stderr_handle = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = restore_stderr.read_to_string(&mut buf);
        buf
    });
    let psql_stdout_handle = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = psql_stdout.read_to_string(&mut buf);
        buf
    });
    let psql_stderr_handle = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = psql_stderr.read_to_string(&mut buf);
        buf
    });

    let pipe_handle = std::thread::spawn(move || -> anyhow::Result<std::process::ChildStdin> {
        psql_stdin
            .write_all(b"BEGIN;\n")
            .context("failed starting explicit PostgreSQL restore transaction")?;
        io::copy(&mut restore_stdout, &mut psql_stdin)
            .context("failed piping pg_restore SQL into psql")?;
        Ok(psql_stdin)
    });

    let decrypt_result = decrypt_stream(&mut input_file, &mut restore_stdin, encryption_key);
    drop(restore_stdin);
    if decrypt_result.is_err() {
        let _ = restore_child.kill();
    }

    let pipe_result = pipe_handle
        .join()
        .unwrap_or_else(|_| Err(anyhow::anyhow!("restore SQL pipe thread panicked")));
    let restore_status = restore_child
        .wait()
        .context("failed waiting for pg_restore")?;

    let replay_sql = build_atomic_erasure_replay_sql(erased_user_ids);
    let commit_result: anyhow::Result<()> = match (&decrypt_result, &restore_status, pipe_result) {
        (Ok(_), status, Ok(mut psql_stdin)) if status.success() => {
            if !replay_sql.is_empty() {
                psql_stdin
                    .write_all(replay_sql.as_bytes())
                    .context("failed writing GDPR erasure replay SQL into psql")?;
            }
            psql_stdin
                .write_all(b"\nCOMMIT;\n")
                .context("failed committing atomic restore transaction")?;
            psql_stdin
                .flush()
                .context("failed flushing psql restore stream")?;
            drop(psql_stdin);
            Ok(())
        }
        (_, _, Ok(mut psql_stdin)) => {
            let _ = psql_stdin.write_all(b"\nROLLBACK;\n");
            let _ = psql_stdin.flush();
            drop(psql_stdin);
            Ok(())
        }
        (_, _, Err(pipe_err)) => {
            let _ = psql_child.kill();
            Err(pipe_err)
        }
    };

    let psql_status = psql_child.wait().context("failed waiting for psql")?;
    let restore_err_text = restore_stderr_handle.join().unwrap_or_default();
    let psql_out_text = psql_stdout_handle.join().unwrap_or_default();
    let psql_err_text = psql_stderr_handle.join().unwrap_or_default();

    if !psql_status.success() {
        bail!(
            "atomic psql restore+replay exited with {psql_status}: {}",
            psql_err_text.trim()
        );
    }
    let decrypted_bytes =
        decrypt_result.context("backup stream decryption failed during restore")?;
    if !restore_status.success() {
        bail!(
            "pg_restore exited with {restore_status}: {}",
            restore_err_text.trim()
        );
    }
    commit_result?;

    let users_erased = if erased_user_ids.is_empty() {
        0
    } else {
        parse_erased_count_from_psql_stdout(&psql_out_text)?
    };
    Ok((decrypted_bytes, users_erased))
}

/// Executes a single encrypted PostgreSQL backup, streams the archive to S3
/// without buffering it in RAM, and runs ADR-0010 retention pruning.
pub async fn run_backup_once(config: &BackupConfig) -> anyhow::Result<BackupReport> {
    let now = Timestamp::now();
    let backup_key = format_backup_object_key(now);
    let pg = config.pg.clone();
    let key = config.encryption_key.clone();

    let dump_file =
        tokio::task::spawn_blocking(move || run_pg_dump_encrypted_to_file_sync(&pg, &key))
            .await
            .context("backup worker task panicked")??;

    let s3 = S3Client::new(config.s3.clone())?;
    let upload_result = s3
        .put_object_from_file(
            &backup_key,
            &dump_file.path,
            "application/octet-stream",
            &dump_file.sha256_hex,
            dump_file.encrypted_bytes,
            DEFAULT_S3_TRANSFER_TIMEOUT,
        )
        .await;
    let _ = tokio::fs::remove_file(&dump_file.path).await;
    upload_result
        .with_context(|| format!("failed uploading encrypted backup to S3 key '{backup_key}'"))?;

    let ledger = S3ErasureLedger::new(s3.clone());
    let prune = prune_backups_and_ledger(&s3, &ledger, config.retention_days, now).await?;

    Ok(BackupReport {
        backup_key,
        encrypted_bytes: dump_file.encrypted_bytes,
        pruned_backups: prune.pruned_backups,
        surviving_backups: prune.surviving_backups,
        pruned_ledger_entries: prune.pruned_ledger_entries,
    })
}

/// Streams `backup_key` from S3 to a private temp file, verifies AEAD
/// integrity, and executes both `pg_restore` and GDPR erasure-ledger replay
/// inside one explicit PostgreSQL transaction.
pub async fn run_restore(
    config: &BackupConfig,
    backup_key_or_name: &str,
) -> anyhow::Result<RestoreReport> {
    let backup_key = normalize_backup_object_key(backup_key_or_name);
    let s3 = S3Client::new(config.s3.clone())?;
    let ledger = S3ErasureLedger::new(s3.clone());

    let erasure_records = ledger
        .read_records()
        .await
        .context("failed to read S3 erasure ledger before restore")?;

    let tmp_path = create_private_temp_path("restore");
    if let Err(err) = s3
        .get_object_to_file(&backup_key, &tmp_path, DEFAULT_S3_TRANSFER_TIMEOUT)
        .await
    {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(err)
            .with_context(|| format!("failed to download backup archive '{backup_key}' from S3"));
    }

    let user_ids: Vec<Uuid> = erasure_records
        .iter()
        .map(|r| r.user_id.into_inner())
        .collect();
    let ledger_entries_checked = user_ids.len();

    let pg = config.pg.clone();
    let key = config.encryption_key.clone();
    let archive_path = tmp_path.clone();
    let restore_result = tokio::task::spawn_blocking(move || {
        run_pg_restore_atomic_from_file_sync(&pg, &archive_path, &key, &user_ids)
    })
    .await
    .context("restore worker task panicked");
    let _ = tokio::fs::remove_file(&tmp_path).await;
    let (decrypted_bytes, users_erased) = restore_result??;

    Ok(RestoreReport {
        backup_key,
        decrypted_bytes,
        ledger_entries_checked,
        users_erased,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_erasure_replay_sql_formats_uuids_and_parses_count() {
        assert_eq!(build_atomic_erasure_replay_sql(&[]), "");

        let id_a = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let id_b = Uuid::parse_str("6ba7b810-9dad-11d1-80b4-00c04fd430c8").unwrap();
        let sql = build_atomic_erasure_replay_sql(&[id_a, id_b]);
        assert!(sql.contains("DELETE FROM public.users WHERE id = ANY(ARRAY["));
        assert!(sql.contains("'550e8400-e29b-41d4-a716-446655440000'"));
        assert!(sql.contains("'6ba7b810-9dad-11d1-80b4-00c04fd430c8'"));
        assert_eq!(
            parse_erased_count_from_psql_stdout("set_config\n2\n").unwrap(),
            2
        );
    }
}
