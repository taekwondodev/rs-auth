use super::{CliCommand, parse_args};

#[test]
fn no_subcommand_starts_server() {
    assert_eq!(parse_args(["rs-server"]), Ok(CliCommand::Serve));
}

#[test]
fn migrate_subcommand_parses_with_and_without_baseline() {
    assert_eq!(
        parse_args(["rs-server", "migrate"]),
        Ok(CliCommand::Migrate { baseline: None })
    );
    assert_eq!(
        parse_args(["rs-server", "migrate", "--baseline", "5"]),
        Ok(CliCommand::Migrate { baseline: Some(5) })
    );
    assert_eq!(
        parse_args(["rs-server", "migrate", "--baseline=5"]),
        Ok(CliCommand::Migrate { baseline: Some(5) })
    );
}

#[test]
fn help_variants_parse() {
    for flag in ["help", "-h", "--help"] {
        assert_eq!(parse_args(["rs-server", flag]), Ok(CliCommand::Help));
    }
}

#[test]
fn invalid_commands_flags_and_baseline_values_fail() {
    assert!(parse_args(["rs-server", "unknown"]).is_err());
    assert!(parse_args(["rs-server", "migrate", "--extra"]).is_err());
    assert!(parse_args(["rs-server", "migrate", "--baseline"]).is_err());
    assert!(parse_args(["rs-server", "migrate", "--baseline", "0"]).is_err());
    assert!(parse_args(["rs-server", "migrate", "--baseline", "-1"]).is_err());
    assert!(parse_args(["rs-server", "migrate", "--baseline", "abc"]).is_err());
    assert!(parse_args(["rs-server", "migrate", "--baseline", "5", "extra"]).is_err());
}
