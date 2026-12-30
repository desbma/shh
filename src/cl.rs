//! Command line interface

use std::{
    ffi::{OsStr, OsString},
    num::NonZeroUsize,
    os::unix::ffi::OsStrExt as _,
    path::PathBuf,
};

use clap::Parser;
use nix::sys::signal;

use crate::systemd;

/// Prefix of an unsandboxed command's profile data path
pub(crate) const UNSANDBOXED_PATH_PREFIX: &str = "+";
/// Prefix of an optional profile data path, after `UNSANDBOXED_PATH_PREFIX`
pub(crate) const OPTIONAL_PATH_PREFIX: &str = "?";

/// Command line arguments
#[derive(Parser, Debug)]
#[command(version, about)]
pub(crate) struct Args {
    #[command(subcommand)]
    pub action: Action,
}

/// How hard we should harden
#[derive(
    Debug,
    Clone,
    Default,
    Eq,
    PartialEq,
    clap::ValueEnum,
    strum::Display,
    serde::Serialize,
    serde::Deserialize,
)]
#[strum(serialize_all = "snake_case")]
#[expect(clippy::arbitrary_source_item_ordering)]
pub(crate) enum HardeningMode {
    /// Try to generate hardening options that are more likely to be portable across systems.
    /// WARNING: This is a best effort attempt, NOT a guarantee. The only way to ensure the options will
    /// work is to profile on the same exact system.
    Generic,
    /// Only generate hardening options with a negligible risk of breaking things
    #[default]
    Standard,
    /// Harden further and prevent circumventing restrictions of some options, with a higher risk of breaking
    /// services. Manual review of the generated options is highly recommended.
    Aggressive,
}

/// Profile data path of a command
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(Eq, PartialEq))]
pub(crate) struct ProfileDataPath {
    pub path: PathBuf,
    /// The service manager runs the command without sandboxing
    pub unsandboxed: bool,
    /// The command may not have run, or may have run without any start command of the service
    pub optional: bool,
}

impl From<OsString> for ProfileDataPath {
    fn from(arg: OsString) -> Self {
        let arg = arg.as_bytes();
        let unsandboxed_path = arg.strip_prefix(UNSANDBOXED_PATH_PREFIX.as_bytes());
        let path = unsandboxed_path.unwrap_or(arg);
        let optional_path = path.strip_prefix(OPTIONAL_PATH_PREFIX.as_bytes());
        Self {
            path: OsStr::from_bytes(optional_path.unwrap_or(path)).into(),
            unsandboxed: unsandboxed_path.is_some(),
            optional: optional_path.is_some(),
        }
    }
}

/// Capability granted to the profiling processes, and removed from the profiled command
#[derive(Debug, Clone, Copy, strum::Display, strum::EnumString, strum::VariantArray)]
#[strum(serialize_all = "snake_case")]
pub(crate) enum TracerCapability {
    DacReadSearch,
    SysPtrace,
}

#[derive(Debug, Eq, PartialEq, clap::Parser, serde::Serialize, serde::Deserialize)]
pub(crate) struct HardeningOptions {
    /// How hard we should harden
    #[arg(short, long, default_value_t, value_enum)]
    pub mode: HardeningMode,
    /// Enable advanced network firewalling.
    /// Only use this if you know that the network addresses and ports of
    /// local system and remote peers will not change
    #[arg(short = 'f', long, default_value_t)]
    pub network_firewalling: bool,
    /// Enable whitelist-based filesystem hardening.
    /// Only use this if you know that the paths accessed by the service will not
    /// change
    #[arg(short = 'w', long, default_value_t)]
    pub filesystem_whitelisting: bool,
    /// When using whitelist-based filesystem hardening, if path whitelist is longer than this value,
    /// try to merge paths into common ancestors
    #[arg(long, default_value = "5")]
    pub merge_paths_threshold: NonZeroUsize,
    /// Disable all systemd options except these (case sensitive).
    /// Other options may be generated as prerequisites or to make these options compatible with profiling data.
    /// For testing only
    #[arg(long, num_args=1..)]
    pub systemd_options: Option<Vec<String>>,
}

impl HardeningOptions {
    /// Build the standard options
    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) fn standard() -> Self {
        Self {
            mode: HardeningMode::Standard,
            network_firewalling: false,
            filesystem_whitelisting: false,
            merge_paths_threshold: NonZeroUsize::MIN,
            systemd_options: None,
        }
    }

    /// Build the strictest options
    pub(crate) fn strict() -> Self {
        Self {
            mode: HardeningMode::Aggressive,
            network_firewalling: true,
            filesystem_whitelisting: true,
            merge_paths_threshold: NonZeroUsize::MAX,
            systemd_options: None,
        }
    }

    pub(crate) fn to_cmd_args(&self) -> Vec<String> {
        let mut args = vec!["-m".to_owned(), self.mode.to_string()];
        if self.network_firewalling {
            args.push("-f".to_owned());
        }
        if self.filesystem_whitelisting {
            args.push("-w".to_owned());
        }
        args.extend([
            "--merge-paths-threshold".to_owned(),
            self.merge_paths_threshold.to_string(),
        ]);
        args
    }

    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !(matches!(self.mode, HardeningMode::Generic) && self.network_firewalling),
            "Network firewalling is incompatible with generic hardening mode"
        );
        anyhow::ensure!(
            !(matches!(self.mode, HardeningMode::Generic) && self.filesystem_whitelisting),
            "Filesystem whitelisting is incompatible with generic hardening mode"
        );
        Ok(())
    }
}

#[derive(Debug, clap::Subcommand)]
#[expect(clippy::arbitrary_source_item_ordering)]
pub(crate) enum Action {
    /// Run a program to profile its behavior
    Run {
        /// The command line to run
        #[arg(num_args = 1.., required = true)]
        command: Vec<OsString>,
        #[command(flatten)]
        instance: ServiceInstance,
        #[command(flatten)]
        hardening_opts: HardeningOptions,
        /// Generate profile data file to be merged with others instead of generating systemd options directly
        #[arg(short, long)]
        profile_data_path: Option<PathBuf>,
        /// Log strace output to this file.
        /// Only use for debugging: this will slow down processing, and may generate a huge file.
        #[arg(short = 'l', long)]
        strace_log_path: Option<PathBuf>,
        /// Start the command without these capabilities in its inheritable and ambient sets
        #[arg(long, hide = true, value_delimiter = ',')]
        drop_caps: Vec<TracerCapability>,
        /// Use the second word of the command line as the program's argv[0]
        #[arg(long, hide = true)]
        argv0: bool,
        /// Exit with the status of the command as soon as it exits, still profiling the processes it leaves running
        #[arg(long, hide = true)]
        forking: bool,
    },
    /// Replace this process with a command, changing what it would get from strace
    #[command(hide = true)]
    Exec {
        /// Capabilities to remove
        #[arg(long, value_delimiter = ',')]
        drop_caps: Vec<TracerCapability>,
        /// Signals to ignore in the program
        #[arg(long, value_delimiter = ',')]
        ignore_signals: Vec<signal::Signal>,
        /// Argument 0 of the program
        #[arg(long)]
        argv0: Option<OsString>,
        /// The program to run
        program: OsString,
        /// The program arguments
        args: Vec<OsString>,
    },
    /// Move the profiling processes of the service running this control command to a sub-control-group
    #[command(hide = true)]
    MoveProfilingProcesses,
    /// Merge profile data from previous runs to generate systemd options
    MergeProfileData {
        #[command(flatten)]
        instance: ServiceInstance,
        #[command(flatten)]
        hardening_opts: HardeningOptions,
        /// Write the merged profile data to this file instead of generating systemd options
        #[arg(short, long)]
        output_path: Option<PathBuf>,
        /// Profile data paths, in service command execution order, each prefixed with '+' if the service manager
        /// runs its command without sandboxing, then with '?' to accept a missing file, if its command may not have run,
        /// or may have run without any start command of the service
        #[arg(required = true)]
        paths: Vec<ProfileDataPath>,
    },
    /// Act on a systemd service unit
    #[clap(subcommand)]
    Service(ServiceAction),
    /// Dump markdown formatted list of supported systemd options
    ListSystemdOptions,
    /// Generate man pages
    #[cfg(feature = "generate-extras")]
    GenManPages {
        /// Target directory (must exist)
        dir: PathBuf,
    },
    /// Generate shell completion
    #[cfg(feature = "generate-extras")]
    #[group(required = true, multiple = false)]
    GenShellCompletions {
        /// Shell to generate for, leave empty for all
        #[arg(short = 's', long)]
        shell: Option<clap_complete::Shell>,
        /// Target directory, leave empty to write to standard output
        dir: Option<PathBuf>,
    },
}

#[derive(Debug, clap::Parser)]
pub(crate) struct Service {
    /// Service unit name.
    /// For template instances, commands also affect the template and its other running instances.
    pub name: String,
    #[command(flatten)]
    pub instance: ServiceInstance,
}

#[derive(Debug, clap::Parser)]
pub(crate) struct ServiceInstance {
    /// Systemd instance of the service ("system" or "user" for per-user instances of the service manager)
    #[arg(short, long, default_value_t, value_enum)]
    pub instance: systemd::InstanceKind,
}

#[derive(Debug, clap::Subcommand)]
#[expect(clippy::arbitrary_source_item_ordering)]
pub(crate) enum ServiceAction {
    /// Add fragment config to service to profile its behavior
    StartProfile {
        #[command(flatten)]
        service: Service,
        #[command(flatten)]
        hardening_opts: HardeningOptions,
        /// Disable immediate service restart
        #[arg(short, long, default_value_t = false)]
        no_restart: bool,
        /// Disable previous hardening fragment, if it exists
        #[arg(short, long, default_value_t = false)]
        refresh: bool,
    },
    /// Get profiling result and remove fragment config from service
    FinishProfile {
        #[command(flatten)]
        service: Service,
        /// Automatically apply hardening config
        #[arg(short, long, default_value_t = false)]
        apply: bool,
        /// Edit generated options before applying them
        #[arg(short, long, default_value_t = false)]
        edit: bool,
        /// Disable immediate service restart
        #[arg(short, long, default_value_t = false)]
        no_restart: bool,
    },
    /// Remove profiling and/or hardening config fragments, and restart service to restore its initial state
    Reset {
        #[command(flatten)]
        service: Service,
    },
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;
    #[cfg(feature = "generate-extras")]
    use clap::error::ErrorKind;

    use super::*;

    #[cfg(feature = "generate-extras")]
    #[test]
    fn gen_shell_completions_single_shell() {
        let result = Args::try_parse_from([
            env!("CARGO_BIN_NAME"),
            "gen-shell-completions",
            "-s",
            "bash",
        ]);
        assert!(result.is_ok());
    }

    #[cfg(feature = "generate-extras")]
    #[test]
    fn gen_shell_completions_all_in_dir() {
        let result =
            Args::try_parse_from([env!("CARGO_BIN_NAME"), "gen-shell-completions", "/tmp"]);
        assert!(result.is_ok());
    }

    #[cfg(feature = "generate-extras")]
    #[test]
    fn gen_shell_completions_rejects_shell_and_dir() {
        let result = Args::try_parse_from([
            env!("CARGO_BIN_NAME"),
            "gen-shell-completions",
            "-s",
            "bash",
            "/tmp",
        ]);
        assert!(result.is_err());
    }

    #[cfg(feature = "generate-extras")]
    #[test]
    fn gen_shell_completions_rejects_no_args() {
        let result = Args::try_parse_from([env!("CARGO_BIN_NAME"), "gen-shell-completions"]);
        assert_eq!(
            result.unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn exec_parses_tracer_capabilities() {
        for (caps, valid) in [("sys_ptrace,dac_read_search", true), ("sys_admin", false)] {
            let result = Args::try_parse_from([
                env!("CARGO_BIN_NAME"),
                "exec",
                "--drop-caps",
                caps,
                "--",
                "true",
            ]);
            assert_eq!(result.is_ok(), valid);
        }
    }

    #[test]
    fn exec_parses_ignored_signals() {
        let parse = |signals| {
            Args::try_parse_from([
                env!("CARGO_BIN_NAME"),
                "exec",
                "--ignore-signals",
                signals,
                "--",
                "true",
            ])
        };
        let Action::Exec { ignore_signals, .. } = parse("SIGPIPE,SIGALRM").unwrap().action else {
            panic!();
        };
        assert_eq!(ignore_signals, [signal::SIGPIPE, signal::SIGALRM]);
        assert!(parse("PIPE").is_err());
    }

    #[test]
    fn merge_profile_data_path_prefixes() {
        // Argument, path, unsandboxed, optional
        let cases: [(&[u8], &[u8], bool, bool); 8] = [
            (b"+/run/a", b"/run/a", true, false),
            (b"/run/+b", b"/run/+b", false, false),
            (b"./+c", b"./+c", false, false),
            (b"?/run/a", b"/run/a", false, true),
            (b"+?/run/b", b"/run/b", true, true),
            (b"?+c", b"+c", false, true),
            (b"/run/?d", b"/run/?d", false, false),
            (b"++d\xff", b"+d\xff", true, false),
        ];
        let args = Args::try_parse_from(
            [env!("CARGO_BIN_NAME"), "merge-profile-data"]
                .map(OsStr::new)
                .into_iter()
                .chain(cases.map(|(arg, ..)| OsStr::from_bytes(arg))),
        )
        .unwrap();
        let Action::MergeProfileData { paths, .. } = args.action else {
            panic!();
        };
        assert_eq!(
            paths,
            cases.map(|(_, path, unsandboxed, optional)| ProfileDataPath {
                path: OsStr::from_bytes(path).into(),
                unsandboxed,
                optional,
            })
        );
    }

    #[test]
    fn verify_cli() {
        Args::command().debug_assert();
    }
}
