mod config;
mod crypto;
mod ledger;
mod retention;
mod runner;

pub use config::{
    BACKUP_DIR_ENV, BACKUP_ENCRYPTION_KEY_ENV, BACKUP_INTERVAL_HOURS_ENV,
    BACKUP_RETENTION_DAYS_ENV, BackupConfig, DEFAULT_BACKUP_DIR, DEFAULT_BACKUP_INTERVAL_HOURS,
    DEFAULT_BACKUP_RETENTION_DAYS, PgTarget,
};
pub use crypto::{
    BACKUP_MAGIC, BackupEncryptionKey, CHUNK_PLAINTEXT_SIZE, MIN_ENCRYPTION_KEY_BYTES,
    decrypt_stream, encrypt_stream,
};
pub use ledger::{
    DEFAULT_ERASURE_LEDGER_PATH, ERASURE_LEDGER_PATH_ENV, ErasureLedgerConfig, ErasureRecord,
    FileErasureLedger,
};
pub use retention::{
    PruneReport, compute_ledger_prune_cutoff, format_backup_filename,
    parse_backup_filename_timestamp, prune_backups_and_ledger,
};
pub use runner::{
    BackupReport, RestoreReport, replay_erasure_ledger, run_backup_daemon, run_backup_once,
    run_restore,
};
