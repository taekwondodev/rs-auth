use std::path::PathBuf;

use super::{CliCommand, parse_args};

#[test]
fn no_subcommand_starts_server() {
    assert_eq!(parse_args(["rs-auth"]), Ok(CliCommand::Serve));
}

#[test]
fn migrate_subcommand_parses_with_and_without_baseline() {
    assert_eq!(
        parse_args(["rs-auth", "migrate"]),
        Ok(CliCommand::Migrate { baseline: None })
    );
    assert_eq!(
        parse_args(["rs-auth", "migrate", "--baseline", "5"]),
        Ok(CliCommand::Migrate { baseline: Some(5) })
    );
    assert_eq!(
        parse_args(["rs-auth", "migrate", "--baseline=5"]),
        Ok(CliCommand::Migrate { baseline: Some(5) })
    );
}

#[test]
fn backup_and_restore_subcommands_parse() {
    assert_eq!(
        parse_args(["rs-auth", "backup"]),
        Ok(CliCommand::Backup { daemon: false })
    );
    assert_eq!(
        parse_args(["rs-auth", "backup", "--daemon"]),
        Ok(CliCommand::Backup { daemon: true })
    );
    assert_eq!(
        parse_args(["rs-auth", "restore", "/var/backups/rs-auth/snap.pgdump.enc"]),
        Ok(CliCommand::Restore {
            backup_file: PathBuf::from("/var/backups/rs-auth/snap.pgdump.enc"),
        })
    );
}

#[test]
fn help_variants_parse() {
    for flag in ["help", "-h", "--help"] {
        assert_eq!(parse_args(["rs-auth", flag]), Ok(CliCommand::Help));
    }
}

#[test]
fn invalid_commands_flags_and_baseline_values_fail() {
    assert!(parse_args(["rs-auth", "unknown"]).is_err());
    assert!(parse_args(["rs-auth", "migrate", "--extra"]).is_err());
    assert!(parse_args(["rs-auth", "migrate", "--baseline"]).is_err());
    assert!(parse_args(["rs-auth", "migrate", "--baseline", "0"]).is_err());
    assert!(parse_args(["rs-auth", "migrate", "--baseline", "-1"]).is_err());
    assert!(parse_args(["rs-auth", "migrate", "--baseline", "abc"]).is_err());
    assert!(parse_args(["rs-auth", "migrate", "--baseline", "5", "extra"]).is_err());
    assert!(parse_args(["rs-auth", "backup", "--unknown"]).is_err());
    assert!(parse_args(["rs-auth", "backup", "--daemon", "extra"]).is_err());
    assert!(parse_args(["rs-auth", "restore"]).is_err());
    assert!(parse_args(["rs-auth", "restore", "--flag"]).is_err());
    assert!(parse_args(["rs-auth", "restore", "a.enc", "b.enc"]).is_err());
}
