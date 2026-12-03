use std::collections::HashMap;
use std::time::Duration;

use crate::migrate::{
    Migration, MigrationAction, checksum, embedded_migrations, migration_pg_config_from,
    plan_migrations,
};

mod migration_filename {
    include!("../../migration_filename.rs");
}

#[test]
fn embedded_migrations_are_ordered_and_exclude_v0_role_bootstrap() {
    let migrations = embedded_migrations();
    let versions: Vec<i32> = migrations.iter().map(|m| m.version).collect();

    assert_eq!(versions, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    for m in migrations {
        assert!(!m.name.is_empty(), "V{} has empty name", m.version);
        assert!(!m.sql.trim().is_empty(), "V{} has empty SQL", m.version);
    }
}

/// Uses the NIST FIPS 180-4 SHA-256 standard test vectors.
#[test]
fn checksum_matches_known_sha256_vectors() {
    assert_eq!(
        checksum(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        checksum("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn parse_migration_filename_valid_and_invalid_cases() {
    assert_eq!(
        migration_filename::parse_migration_filename("V1__Create_User_Table.sql"),
        Some((1, "Create_User_Table"))
    );
    assert_eq!(
        migration_filename::parse_migration_filename("V12__OAuth_Clients.sql"),
        Some((12, "OAuth_Clients"))
    );
    assert_eq!(
        migration_filename::parse_migration_filename("README.md"),
        None
    );
    assert_eq!(
        migration_filename::parse_migration_filename("V__No_Version.sql"),
        None
    );
    assert_eq!(
        migration_filename::parse_migration_filename("V1_Single_Underscore.sql"),
        None
    );
    assert_eq!(
        migration_filename::parse_migration_filename("V1__.sql"),
        None
    );
    assert_eq!(
        migration_filename::parse_migration_filename("V-1__Negative.sql"),
        None
    );
    assert_eq!(
        migration_filename::parse_migration_filename("V1__No_Ext.txt"),
        None
    );
}

#[test]
fn plan_migrations_handles_fresh_idempotent_partial_and_checksum_mismatch() {
    let migrations = [
        Migration {
            version: 1,
            name: "First",
            sql: "CREATE TABLE a ();",
        },
        Migration {
            version: 2,
            name: "Second",
            sql: "CREATE TABLE b ();",
        },
    ];

    let fresh = plan_migrations(&migrations, &HashMap::new(), None).unwrap();
    let fresh_actions: Vec<MigrationAction> = fresh.iter().map(|(_, _, a)| *a).collect();
    assert_eq!(
        fresh_actions,
        vec![MigrationAction::Apply(1), MigrationAction::Apply(2)],
        "fresh DB must apply all migrations in order"
    );

    let mut partial_applied = HashMap::new();
    partial_applied.insert(1, checksum(migrations[0].sql));
    let partial = plan_migrations(&migrations, &partial_applied, None).unwrap();
    let partial_actions: Vec<MigrationAction> = partial.iter().map(|(_, _, a)| *a).collect();
    assert_eq!(
        partial_actions,
        vec![MigrationAction::Skip(1), MigrationAction::Apply(2)],
        "partial DB must skip applied migrations and apply pending ones"
    );

    let mut all_applied = partial_applied.clone();
    all_applied.insert(2, checksum(migrations[1].sql));
    let idem = plan_migrations(&migrations, &all_applied, None).unwrap();
    let idem_actions: Vec<MigrationAction> = idem.iter().map(|(_, _, a)| *a).collect();
    assert_eq!(
        idem_actions,
        vec![MigrationAction::Skip(1), MigrationAction::Skip(2)],
        "fully applied DB must skip every migration"
    );

    let mut tampered = HashMap::new();
    tampered.insert(1, "deadbeef".to_string());
    let err = plan_migrations(&migrations, &tampered, None).unwrap_err();
    assert!(
        err.to_string().contains("Checksum mismatch"),
        "a tampered checksum must fail loudly"
    );
}

#[test]
fn plan_migrations_supports_baseline_adoption_and_validates_target() {
    let migrations = embedded_migrations();

    let plan = plan_migrations(migrations, &HashMap::new(), Some(5)).unwrap();
    let actions: Vec<MigrationAction> = plan.iter().map(|(_, _, a)| *a).collect();
    assert_eq!(
        actions,
        vec![
            MigrationAction::Baseline(1),
            MigrationAction::Baseline(2),
            MigrationAction::Baseline(3),
            MigrationAction::Baseline(4),
            MigrationAction::Baseline(5),
            MigrationAction::Apply(6),
            MigrationAction::Apply(7),
            MigrationAction::Apply(8),
        ],
        "baseline at V5 must adopt V1..V5 without schema_migrations rows and still apply V6..V8"
    );

    let partial = plan_migrations(migrations, &HashMap::new(), Some(3)).unwrap();
    let partial_actions: Vec<MigrationAction> = partial.iter().map(|(_, _, a)| *a).collect();
    assert_eq!(
        partial_actions,
        vec![
            MigrationAction::Baseline(1),
            MigrationAction::Baseline(2),
            MigrationAction::Baseline(3),
            MigrationAction::Apply(4),
            MigrationAction::Apply(5),
            MigrationAction::Apply(6),
            MigrationAction::Apply(7),
            MigrationAction::Apply(8),
        ],
        "baseline at V3 must adopt V1..V3 and apply V4..V8"
    );

    assert!(
        plan_migrations(migrations, &HashMap::new(), Some(99)).is_err(),
        "unknown baseline version must be rejected"
    );

    let mut applied = HashMap::new();
    applied.insert(4, checksum(migrations[3].sql));
    assert!(
        plan_migrations(migrations, &applied, Some(3)).is_err(),
        "baseline behind an already-applied version must be rejected"
    );
}

#[test]
fn migration_pg_config_prefers_database_url_and_sets_default_timeout() {
    let vars = HashMap::from([
        (
            "DATABASE_URL",
            "postgres://migrator:secret@db.internal:5432/auth_db",
        ),
        ("DB_HOST", "ignored"),
    ]);
    let cfg = migration_pg_config_from(|k| vars.get(k).map(|v| (*v).to_string())).unwrap();
    assert_eq!(cfg.get_user(), Some("migrator"));
    assert_eq!(cfg.get_dbname(), Some("auth_db"));
    assert_eq!(cfg.get_ports(), &[5432]);
    assert_eq!(cfg.get_connect_timeout(), Some(&Duration::from_secs(15)));
}

#[test]
fn migration_pg_config_prefers_superuser_over_app_role() {
    let vars = HashMap::from([
        ("DB_HOST", "localhost"),
        ("DB_PORT", "5432"),
        ("POSTGRES_DB", "server_db"),
        ("POSTGRES_SUPERUSER", "postgres"),
        ("POSTGRES_SUPERUSER_PASSWORD", "supersecret"),
        ("POSTGRES_USER", "server_app"),
        ("POSTGRES_PASSWORD", "appsecret"),
    ]);
    let cfg = migration_pg_config_from(|k| vars.get(k).map(|v| (*v).to_string())).unwrap();
    assert_eq!(cfg.get_user(), Some("postgres"));
    assert_eq!(cfg.get_dbname(), Some("server_db"));
    assert_eq!(cfg.get_connect_timeout(), Some(&Duration::from_secs(15)));
}

#[test]
fn migration_pg_config_rejects_half_configured_superuser() {
    let vars = HashMap::from([
        ("DB_HOST", "localhost"),
        ("DB_PORT", "5432"),
        ("POSTGRES_DB", "server_db"),
        ("POSTGRES_SUPERUSER", "postgres"),
        ("POSTGRES_USER", "server_app"),
        ("POSTGRES_PASSWORD", "appsecret"),
    ]);
    let err = migration_pg_config_from(|k| vars.get(k).map(|v| (*v).to_string())).unwrap_err();
    assert!(err.to_string().contains("POSTGRES_SUPERUSER_PASSWORD"));
}

#[test]
fn migration_pg_config_falls_back_to_postgres_user_when_superuser_absent() {
    let vars = HashMap::from([
        ("DB_HOST", "localhost"),
        ("DB_PORT", "5432"),
        ("POSTGRES_DB", "server_db"),
        ("POSTGRES_USER", "migrator"),
        ("POSTGRES_PASSWORD", "pw"),
    ]);
    let cfg = migration_pg_config_from(|k| vars.get(k).map(|v| (*v).to_string())).unwrap();
    assert_eq!(cfg.get_user(), Some("migrator"));
    assert_eq!(cfg.get_dbname(), Some("server_db"));
}

#[test]
fn migration_pg_config_errors_when_required_vars_missing() {
    let vars: HashMap<&str, &str> = HashMap::new();
    assert!(migration_pg_config_from(|k| vars.get(k).map(|v| (*v).to_string())).is_err());
}
