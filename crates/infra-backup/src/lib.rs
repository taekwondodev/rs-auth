mod config;
mod crypto;
mod ledger;
mod retention;
mod runner;
mod s3;

pub use config::{
    BACKUP_ENCRYPTION_KEY_ENV, BACKUP_RETENTION_DAYS_ENV, BackupConfig,
    DEFAULT_BACKUP_RETENTION_DAYS, PgTarget,
};
pub use crypto::{
    BACKUP_MAGIC, BackupEncryptionKey, CHUNK_PLAINTEXT_SIZE, MIN_ENCRYPTION_KEY_BYTES,
    decrypt_stream, encrypt_stream,
};
pub use ledger::{ERASURE_LEDGER_PREFIX, ErasureRecord, LEDGER_HEALTH_TIMEOUT, S3ErasureLedger};
pub use retention::{
    BACKUPS_PREFIX, PruneReport, compute_ledger_prune_cutoff, format_backup_filename,
    format_backup_object_key, normalize_backup_object_key, parse_backup_filename_timestamp,
    prune_backups_and_ledger,
};
pub use runner::{BackupReport, RestoreReport, run_backup_once, run_restore};
pub use s3::{
    DEFAULT_S3_REGION, DEFAULT_S3_REQUEST_TIMEOUT, DEFAULT_S3_TRANSFER_TIMEOUT,
    S3_ACCESS_KEY_ID_ENV, S3_BUCKET_ENV, S3_ENDPOINT_ENV, S3_FORCE_PATH_STYLE_ENV, S3_REGION_ENV,
    S3_SECRET_ACCESS_KEY_ENV, S3Client, S3Config,
};
