use std::path::PathBuf;

pub const USAGE: &str = "\
Usage: rs-auth [COMMAND]

Commands:
  (none)                          Start the public and internal HTTP servers
  migrate [--baseline <VERSION>]  Apply pending SQL migrations (optionally adopting V1..VERSION)
  backup [--daemon]               Create an encrypted PostgreSQL backup (or run scheduled daemon)
  restore <BACKUP_FILE>           Decrypt, restore a backup, and replay the GDPR erasure ledger
  help                            Show this usage message";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Serve,
    Migrate { baseline: Option<i32> },
    Backup { daemon: bool },
    Restore { backup_file: PathBuf },
    Help,
}

pub fn parse_args<I, S>(args: I) -> Result<CliCommand, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let _program = iter.next();

    let Some(first) = iter.next() else {
        return Ok(CliCommand::Serve);
    };

    match first.as_ref() {
        "migrate" => parse_migrate_args(iter),
        "backup" => parse_backup_args(iter),
        "restore" => parse_restore_args(iter),
        "help" | "-h" | "--help" => {
            if iter.next().is_some() {
                return Err(format!("Unexpected extra arguments.\n\n{USAGE}"));
            }
            Ok(CliCommand::Help)
        }
        other => Err(format!("Unknown command '{other}'.\n\n{USAGE}")),
    }
}

fn parse_backup_args<I, S>(mut rest: I) -> Result<CliCommand, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let Some(flag) = rest.next() else {
        return Ok(CliCommand::Backup { daemon: false });
    };
    if flag.as_ref() != "--daemon" {
        return Err(format!(
            "Unknown flag '{}' for backup.\n\n{USAGE}",
            flag.as_ref()
        ));
    }
    if rest.next().is_some() {
        return Err(format!("Unexpected extra arguments.\n\n{USAGE}"));
    }
    Ok(CliCommand::Backup { daemon: true })
}

fn parse_restore_args<I, S>(mut rest: I) -> Result<CliCommand, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let Some(file) = rest.next() else {
        return Err(format!("Missing <BACKUP_FILE> for restore.\n\n{USAGE}"));
    };
    let raw = file.as_ref().trim();
    if raw.is_empty() || raw.starts_with('-') {
        return Err(format!(
            "Invalid backup file argument '{}'.\n\n{USAGE}",
            file.as_ref()
        ));
    }
    if rest.next().is_some() {
        return Err(format!("Unexpected extra arguments.\n\n{USAGE}"));
    }
    Ok(CliCommand::Restore {
        backup_file: PathBuf::from(raw),
    })
}

fn parse_migrate_args<I, S>(mut rest: I) -> Result<CliCommand, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let Some(flag) = rest.next() else {
        return Ok(CliCommand::Migrate { baseline: None });
    };

    let version_str = if flag.as_ref() == "--baseline" {
        rest.next()
            .ok_or_else(|| format!("Missing version after '--baseline'.\n\n{USAGE}"))?
            .as_ref()
            .to_string()
    } else if let Some(val) = flag.as_ref().strip_prefix("--baseline=") {
        val.to_string()
    } else {
        return Err(format!(
            "Unknown flag '{}' for migrate.\n\n{USAGE}",
            flag.as_ref()
        ));
    };

    if rest.next().is_some() {
        return Err(format!("Unexpected extra arguments.\n\n{USAGE}"));
    }

    let version: i32 = version_str
        .parse()
        .ok()
        .filter(|&v| v >= 1)
        .ok_or_else(|| {
            format!(
                "Invalid baseline version '{version_str}': expected a positive integer.\n\n{USAGE}"
            )
        })?;

    Ok(CliCommand::Migrate {
        baseline: Some(version),
    })
}

#[cfg(test)]
mod tests;
