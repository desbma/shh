//! Extra CLI functionality for man pages and shell completions.

use std::{io, path::Path};

use anyhow::Result;
use clap::{CommandFactory as _, ValueEnum as _};
use clap_complete::Shell;

use crate::cl;

/// Build the end-user command line without packaging or internal commands
fn end_user_command() -> clap::Command {
    let cli = cl::Args::command();
    let subcommands = cli
        .get_subcommands()
        .filter(|s| !s.is_hide_set() && !s.get_name().starts_with("gen-"));
    clap::Command::new(env!("CARGO_BIN_NAME"))
        .version(env!("CARGO_PKG_VERSION"))
        .about(env!("CARGO_PKG_DESCRIPTION"))
        .subcommand_required(true)
        .subcommands(subcommands.cloned())
}

/// Generate man pages to the specified directory.
pub(crate) fn generate_man_pages(dir: &Path) -> Result<()> {
    clap_mangen::generate_to(end_user_command(), dir)?;
    Ok(())
}

/// Generate shell completions
///
/// If `shell` is specified, generates only for that shell.
/// If `dir` is specified, generates all completions into that directory.
pub(crate) fn generate_shell_completions(shell: Option<Shell>, dir: Option<&Path>) -> Result<()> {
    let name = env!("CARGO_BIN_NAME");
    let mut cmd = end_user_command();

    if let Some(shell) = shell {
        if let Some(dir) = dir {
            clap_complete::generate_to(shell, &mut cmd, name, dir)?;
        } else {
            clap_complete::generate(shell, &mut cmd, name, &mut io::stdout());
        }
    } else if let Some(dir) = dir {
        let shells = Shell::value_variants();
        for shell_i in shells {
            clap_complete::generate_to(*shell_i, &mut cmd, name, dir)?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn man_pages_generated() {
        let dir = tempfile::tempdir().unwrap();
        generate_man_pages(dir.path()).unwrap();
        let entries: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert!(!entries.is_empty());
        for entry in entries {
            let path = entry.unwrap().path();
            assert!(path.extension().is_some_and(|e| e == "1"));
            let content = fs::read_to_string(&path).unwrap();
            assert!(!content.is_empty());
        }
    }

    #[test]
    fn shell_completions_generated() {
        let dir = tempfile::tempdir().unwrap();
        generate_shell_completions(None, Some(dir.path())).unwrap();
        let entries: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert!(!entries.is_empty());
        for entry in entries {
            let content = fs::read_to_string(entry.unwrap().path()).unwrap();
            assert!(!content.is_empty());
        }
    }

    #[test]
    fn end_user_subcommands() {
        let cmd = end_user_command();
        let names: Vec<_> = cmd.get_subcommands().map(clap::Command::get_name).collect();
        assert_eq!(
            names,
            [
                "run",
                "merge-profile-data",
                "service",
                "list-systemd-options"
            ]
        );
    }
}
