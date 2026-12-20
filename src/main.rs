//! Systemd Hardening Helper

#![cfg_attr(all(feature = "nightly", test), feature(test))]

mod cl;
mod profile;
mod strace;
mod summarize;
mod sysctl;
mod systemd;

#[cfg(feature = "generate-extras")]
mod extras;

use std::{
    env,
    ffi::{OsStr, OsString},
    fs, io,
    os::unix::process::CommandExt as _,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    thread::{self, sleep},
    time::Duration,
};

use anyhow::Context as _;
use clap::Parser as _;
use itertools::Itertools as _;
use nix::{sys::prctl, unistd};

/// Oldest supported systemd version
const MIN_SYSTEMD_VERSION: systemd::SystemdVersion = systemd::SystemdVersion::new(252, 0);
/// Oldest supported strace version
const MIN_STRACE_VERSION: strace::StraceVersion = strace::StraceVersion::new(6, 6);

/// Read the privileges of the current process
fn process_privileges() -> anyhow::Result<systemd::ProcessPrivileges> {
    Ok(systemd::ProcessPrivileges {
        root: unistd::geteuid().is_root(),
        no_new_privs: prctl::get_no_new_privs().context("Failed to read no_new_privs flag")?,
    })
}

/// Get the Quadlet unit path a service was generated from, or none if the unit config is unreadable
fn container_unit_source(service: &systemd::Service) -> Option<PathBuf> {
    match service.container_unit_source() {
        Ok(source) => source,
        Err(err) => {
            log::warn!(
                "Failed to read the service unit config, no container option will be reported: {err:#}"
            );
            None
        }
    }
}

/// Format options as one per line
fn format_options(opts: &[systemd::OptionWithValue<String>]) -> String {
    opts.iter()
        .map(|o| format!("{o}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Report the podman container options resolved for a service generated from a Quadlet unit
fn report_container_options(source: Option<&Path>, opts: &[systemd::OptionWithValue<String>]) {
    let Some(source) = source else {
        return;
    };
    if opts.is_empty() {
        return;
    }
    log::info!(
        "Resolved podman container options, to add to the [Container] section of {source:?}:\n{}",
        format_options(opts)
    );
}

/// Report the systemd options resolved for a service
fn report_service_options(opts: &[systemd::OptionWithValue<String>]) {
    log::info!("Resolved systemd options:\n{}", format_options(opts));
}

/// Find the first executed file that may grant privileges which the tracer of a system instance profile voids
fn exec_losing_privileges<'a>(
    actions: &'a [summarize::ProgramAction],
    instance_kind: &systemd::InstanceKind,
    privileges: &systemd::ProcessPrivileges,
    ambient_sys_ptrace: bool,
) -> Option<&'a Path> {
    if !matches!(instance_kind, systemd::InstanceKind::System)
        || privileges.root
        || privileges.no_new_privs
        || ambient_sys_ptrace
    {
        return None;
    }
    actions.iter().find_map(|action| match action {
        summarize::ProgramAction::ExecGrantingPrivileges(path) => Some(path.as_path()),
        _ => None,
    })
}

/// Replace the current process with a program, after removing capabilities from its inheritable and ambient sets
fn exec_without_caps(
    caps: &[cl::TracerCapability],
    program: &OsStr,
    args: &[OsString],
) -> anyhow::Result<()> {
    let mut sets = rustix::thread::capabilities(None).context("Failed to read capability sets")?;
    for cap in caps {
        // Removing a capability from the inheritable set also removes it from the ambient set
        sets.inheritable.remove(match cap {
            cl::TracerCapability::SysPtrace => rustix::thread::CapabilitySet::SYS_PTRACE,
            cl::TracerCapability::DacReadSearch => rustix::thread::CapabilitySet::DAC_READ_SEARCH,
        });
    }
    rustix::thread::set_capabilities(None, sets).context("Failed to write capability sets")?;
    Err(Command::new(program).args(args).exec())
        .with_context(|| format!("Failed to execute {program:?}"))
}

fn edit_file(path: &Path) -> anyhow::Result<()> {
    let editor = env::var("VISUAL")
        .or_else(|_| env::var("EDITOR"))
        .unwrap_or_else(|_| {
            log::warn!("Neither VISUAL or EDITOR environment variable is set, defaulting to nano");
            "nano".into()
        });
    let editor_args = shlex::split(&editor)
        .ok_or_else(|| anyhow::anyhow!("Unable to parse environment variable value {editor:?}"))?;
    let (first_arg, other_args) = editor_args
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("Empty editor environment variable value"))?;
    let status = Command::new(first_arg)
        .args(other_args)
        .arg(path)
        .status()?;
    anyhow::ensure!(status.success(), "Editor failed with status {status}");
    Ok(())
}

#[expect(clippy::too_many_lines)]
fn main() -> anyhow::Result<()> {
    // Init logger
    simple_logger::SimpleLogger::new()
        .with_level(if cfg!(debug_assertions) {
            log::LevelFilter::Debug
        } else {
            log::LevelFilter::Info
        })
        .env()
        .init()
        .context("Failed to setup logger")?;

    // Parse cl args
    let args = cl::Args::parse();

    // Started under strace, before any other process whose exec the trace would show
    if let cl::Action::Exec {
        drop_caps,
        program,
        args: program_args,
    } = &args.action
    {
        return exec_without_caps(drop_caps, program, program_args);
    }

    // Get versions
    let sd_version =
        systemd::SystemdVersion::local_system().context("Failed to get systemd version")?;
    let kernel_version =
        systemd::KernelVersion::local_system().context("Failed to get Linux kernel version")?;
    let strace_version =
        strace::StraceVersion::local_system().context("Failed to get strace version")?;
    log::info!(
        "Detected versions: Systemd {sd_version}, Linux kernel {kernel_version}, strace {strace_version}"
    );
    anyhow::ensure!(
        sd_version >= MIN_SYSTEMD_VERSION,
        "Systemd version >={MIN_SYSTEMD_VERSION} is required"
    );
    anyhow::ensure!(
        strace_version >= MIN_STRACE_VERSION,
        "Strace version >={MIN_STRACE_VERSION} is required"
    );

    // Handle CL args
    match args.action {
        cl::Action::Run {
            mut command,
            instance,
            hardening_opts,
            profile_data_path,
            strace_log_path,
            drop_caps,
        } => {
            hardening_opts
                .validate()
                .context("Invalid command line options")?;

            let sysctl_state = sysctl::State::fetch()?;

            // Lock the profile data file before the trace starts, for readers to wait for it
            let profile_output = profile_data_path
                .map(|path| profile::ProfileWriter::create(&path).map(|writer| (path, writer)))
                .transpose()?;

            // Run strace
            if !drop_caps.is_empty() {
                let shh_bin =
                    env::current_exe().context("Failed to get current executable path")?;
                command.splice(
                    ..0,
                    [
                        shh_bin.into_os_string(),
                        "exec".into(),
                        "--drop-caps".into(),
                        drop_caps.iter().join(",").into(),
                        "--".into(),
                    ],
                );
            }
            let st = Arc::new(
                strace::Strace::run(
                    &command,
                    strace_log_path,
                    hardening_opts.network_firewalling,
                )
                .context("Failed to setup strace profiling")?,
            );

            // Start signal handling thread
            let mut signals = signal_hook::iterator::Signals::new([
                signal_hook::consts::signal::SIGINT,
                signal_hook::consts::signal::SIGQUIT,
                signal_hook::consts::signal::SIGTERM,
            ])
            .context("Failed to setup signal handlers")?;
            let st_sig = Arc::clone(&st);
            thread::spawn(move || {
                for sig in signals.forever() {
                    // Propagate signal to strace after this delay, in most cases everything should have already stopped
                    const SIGNAL_STRACE_STOP_DELAY: Duration = Duration::from_secs(5);

                    log::info!("Got signal {sig:?}");
                    sleep(SIGNAL_STRACE_STOP_DELAY);
                    log::info!("Stopping strace");
                    st_sig.stop();
                }
            });

            // Initialize state
            let working_dir = env::current_dir().context("Failed to read current directory")?;
            let state = summarize::ProgramState::new(&working_dir, sysctl_state.ipv6_bindv6only);

            // Summarize actions
            let handled = summarize::handled_syscall_names();
            let logs = st
                .log_lines(handled)
                .context("Failed to setup strace output reader")?;
            let actions = if drop_caps.is_empty() {
                summarize::summarize(logs, state)
            } else {
                summarize::summarize(summarize::skip_launcher(logs), state)
            }
            .context("Failed to summarize syscalls")?;
            log::debug!("{actions:?}");
            // A command that never started leaves no exec in the trace
            anyhow::ensure!(
                actions
                    .iter()
                    .any(|a| matches!(a, summarize::ProgramAction::Exec(_))),
                "The profiled command never started"
            );
            let privileges = process_privileges()?;
            let ambient_sys_ptrace = rustix::thread::capability_is_in_ambient_set(
                rustix::thread::CapabilitySet::SYS_PTRACE,
            )
            .context("Failed to read ambient capability set")?;
            if let Some(path) = exec_losing_privileges(
                &actions,
                &instance.instance,
                &privileges,
                ambient_sys_ptrace,
            ) {
                anyhow::bail!(
                    "Executing {path:?} may grant privileges, which a tracer lacking CAP_SYS_PTRACE voids"
                );
            }

            if let Some((path, profile_writer)) = profile_output {
                // Dump profile data
                log::info!("Writing profile data into {path:?}...");
                profile_writer.write(&actions)?;
            } else {
                // Resolve
                let sd_opts = systemd::build_options(&systemd::OptionContext {
                    systemd_version: &sd_version,
                    kernel_version: &kernel_version,
                    sysctl_state: &sysctl_state,
                    instance_kind: &instance.instance,
                    privileges: &privileges,
                    root: Path::new("/"),
                    container_unit: false,
                    hardening_opts: &hardening_opts,
                });
                let resolved_opts =
                    systemd::resolve(&sd_opts, &actions, &working_dir, &hardening_opts);

                // Report
                systemd::report_options(resolved_opts);
            }
        }
        cl::Action::MergeProfileData {
            instance,
            hardening_opts,
            container_unit,
            paths,
        } => {
            hardening_opts
                .validate()
                .context("Invalid command line options")?;

            // Build supported systemd options
            let sd_opts = systemd::build_options(&systemd::OptionContext {
                systemd_version: &sd_version,
                kernel_version: &kernel_version,
                sysctl_state: &sysctl::State::fetch()?,
                instance_kind: &instance.instance,
                privileges: &process_privileges()?,
                root: Path::new("/"),
                container_unit: container_unit.is_some(),
                hardening_opts: &hardening_opts,
            });

            // Load and merge profile data
            let profiles = paths
                .iter()
                .map(|path| profile::read(path))
                .collect::<anyhow::Result<Vec<_>>>()?;
            // An instance started before its unit was profiled ran no profiled command
            if profiles.iter().all(Option::is_none) {
                log::info!("No profile data in {paths:?}, the service instance was not profiled");
                return Ok(());
            }
            let mut actions: Vec<summarize::ProgramAction> = Vec::new();
            for (path, profile) in paths.iter().zip(profiles) {
                actions.push(summarize::ProgramAction::CommandStart);
                actions.extend(
                    profile.with_context(|| format!("Missing profile data file {path:?}"))?,
                );
            }
            log::debug!("{actions:?}");

            // Resolve
            let working_dir = env::current_dir().context("Failed to read current directory")?;
            let resolved_opts = systemd::resolve(&sd_opts, &actions, &working_dir, &hardening_opts);

            // Report
            let (container_opts, service_opts) = resolved_opts
                .into_iter()
                .partition(|opt| opt.name == "DropCapability");
            systemd::report_options(service_opts);
            if let Some(source) = container_unit {
                systemd::report_container_options(container_opts, &source);
            }

            // Remove profile data files
            for path in paths {
                fs::remove_file(&path)
                    .with_context(|| format!("Failed to remove profile file {path:?}"))?;
            }
        }
        cl::Action::Service(cl::ServiceAction::StartProfile {
            service,
            hardening_opts,
            no_restart,
            refresh,
        }) => {
            hardening_opts
                .validate()
                .context("Invalid command line options")?;

            let service = systemd::Service::new(&service.name, service.instance.instance)
                .context("Invalid service name")?;
            log::info!(
                "Current service exposure level: {}",
                service
                    .get_exposure_level()
                    .context("Failed to get exposure level")?
            );
            if refresh {
                let moved = service
                    .rename_hardening_fragment()
                    .context("Failed to move existing systemd hardening fragment")?;
                if moved {
                    service
                        .reload_unit_config()
                        .context("Failed to reload systemd config")?;
                }
            }
            service
                .add_profile_fragment(&hardening_opts)
                .context("Failed to write systemd unit profiling fragment")?;
            if no_restart {
                log::warn!(
                    "Profiling config will only be applied when systemd config is reloaded, and service restarted"
                );
            } else {
                service
                    .reload_unit_config()
                    .context("Failed to reload systemd config")?;
                service
                    .action("restart", false)
                    .context("Failed to restart service")?;
            }
        }
        cl::Action::Service(cl::ServiceAction::FinishProfile {
            service,
            apply,
            edit,
            no_restart,
        }) => {
            let service = systemd::Service::new(&service.name, service.instance.instance)
                .context("Invalid service name")?;
            let cursor = systemd::JournalCursor::current()?;
            // Capture invocation ID before stop, as systemd may clear it for template instances
            let invocation = service
                .invocation_id()
                .context("Failed to get invocation id (is the service running?)")?;
            // Capture the Quadlet unit path before the profiling fragment removal makes it unreadable
            let container_source = container_unit_source(&service);
            service
                .action("stop", true)
                .context("Failed to stop service")?;
            service
                .remove_profile_fragment()
                .context("Failed to remove systemd unit profiling fragment")?;
            let resolved_opts = service.profiling_result_retry(&cursor, &invocation)?;
            report_service_options(&resolved_opts.service);
            report_container_options(container_source.as_deref(), &resolved_opts.container);
            if apply && !resolved_opts.service.is_empty() {
                let fragment_path = service
                    .add_hardening_fragment(resolved_opts.service)
                    .context("Failed to write systemd unit hardening fragment")?;
                if edit {
                    edit_file(&fragment_path).with_context(|| {
                        format!("Failed to edit geneted frament {fragment_path:?}")
                    })?;
                }
            }
            service
                .reload_unit_config()
                .context("Failed to reload systemd config")?;
            if apply {
                log::info!(
                    "New service exposure level: {}",
                    service
                        .get_exposure_level()
                        .context("Failed to get exposure level")?
                );
            }
            service
                .reset_failed()
                .context("Failed to reset restart count")?;
            if !no_restart {
                service
                    .action("start", false)
                    .context("Failed to start service")?;
            }
        }
        cl::Action::Service(cl::ServiceAction::Reset { service }) => {
            let service = systemd::Service::new(&service.name, service.instance.instance)?;
            let _ = service.remove_profile_fragment();
            let _ = service.remove_hardening_fragment();
            service
                .reload_unit_config()
                .context("Failed to reload systemd config")?;
            let _ = service.action("try-restart", true);
        }
        cl::Action::ListSystemdOptions => {
            println!("# Supported systemd options\n");
            let mut sd_opts = systemd::build_options(&systemd::OptionContext {
                systemd_version: &sd_version,
                kernel_version: &kernel_version,
                sysctl_state: &sysctl::State::all(),
                instance_kind: &systemd::InstanceKind::System,
                privileges: &systemd::ProcessPrivileges::ROOT,
                root: Path::new("/"),
                container_unit: false,
                hardening_opts: &cl::HardeningOptions::strict(),
            });
            sd_opts.sort_unstable_by_key(|o| o.name);
            {
                let mut stdout = io::stdout().lock();
                for sd_opt in sd_opts {
                    sd_opt
                        .write_markdown(&mut stdout)
                        .context("Failed to write markdown output")?;
                }
            }
        }
        cl::Action::Exec { .. } => unreachable!(),
        #[cfg(feature = "generate-extras")]
        cl::Action::GenManPages { dir } => {
            extras::generate_man_pages(&dir)?;
        }
        #[cfg(feature = "generate-extras")]
        cl::Action::GenShellCompletions { shell, dir } => {
            extras::generate_shell_completions(shell, dir.as_deref())?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn exec_losing_privileges_tracer() {
        let path = PathBuf::from("/usr/bin/passwd");
        let actions = [
            summarize::ProgramAction::Exec(path.clone()),
            summarize::ProgramAction::ExecGrantingPrivileges(path.clone()),
            summarize::ProgramAction::ExecGrantingPrivileges("/usr/bin/su".into()),
        ];
        let system = systemd::InstanceKind::System;
        let non_root = systemd::ProcessPrivileges {
            root: false,
            no_new_privs: false,
        };
        assert_eq!(
            exec_losing_privileges(&actions, &system, &non_root, false),
            Some(path.as_path())
        );

        // A user instance, a tracer holding the capability, or privileges voided without the tracer
        for (instance_kind, privileges, ambient_sys_ptrace) in [
            (systemd::InstanceKind::User, &non_root, false),
            (system.clone(), &systemd::ProcessPrivileges::ROOT, false),
            (
                system.clone(),
                &systemd::ProcessPrivileges {
                    no_new_privs: true,
                    ..non_root
                },
                false,
            ),
            (system.clone(), &non_root, true),
        ] {
            assert_eq!(
                exec_losing_privileges(&actions, &instance_kind, privileges, ambient_sys_ptrace),
                None
            );
        }

        // No exec that may grant privileges
        assert_eq!(
            exec_losing_privileges(&actions[..1], &system, &non_root, false),
            None
        );
    }
}
