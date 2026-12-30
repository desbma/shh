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
    convert::Infallible,
    env,
    ffi::{OsStr, OsString},
    fs,
    io::{self, Read as _, Write as _},
    mem::MaybeUninit,
    os::unix::process::{CommandExt as _, ExitStatusExt as _},
    path::{Path, PathBuf},
    process::{self, Command, ExitStatus},
    ptr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, sleep},
    time::Duration,
};

use anyhow::Context as _;
use clap::Parser as _;
use itertools::Itertools as _;
use nix::{
    libc,
    sys::{prctl, signal, signalfd},
    unistd,
};

/// Oldest supported systemd version
const MIN_SYSTEMD_VERSION: systemd::SystemdVersion = systemd::SystemdVersion::new(252, 0);
/// Oldest supported strace version
const MIN_STRACE_VERSION: strace::StraceVersion = strace::StraceVersion::new(6, 6);

/// Sender of the signals the kernel generates, like those of a terminal
const KERNEL_PID: unistd::Pid = unistd::Pid::from_raw(0);

/// Signals relayed to the profiled command, or stopping its profiling
const HANDLED_SIGNALS: [signal::Signal; 15] = [
    signal::SIGHUP,
    signal::SIGINT,
    signal::SIGQUIT,
    signal::SIGUSR1,
    signal::SIGUSR2,
    signal::SIGALRM,
    signal::SIGTERM,
    signal::SIGSTKFLT,
    signal::SIGCONT,
    signal::SIGURG,
    signal::SIGVTALRM,
    signal::SIGPROF,
    signal::SIGWINCH,
    signal::SIGIO,
    signal::SIGPWR,
];

/// Signal actions `shh` was started with, to give back to the profiled command
///
/// Each one is `SIG_ERR` until `read_inherited_actions` sets it
static INHERITED_ACTIONS: [(signal::Signal, AtomicUsize); 2] = [
    (signal::SIGPIPE, AtomicUsize::new(libc::SIG_ERR)),
    (signal::SIGALRM, AtomicUsize::new(libc::SIG_ERR)),
];

/// Registration of `read_inherited_actions` to run before `main`
#[used]
#[unsafe(link_section = ".init_array")]
static READ_INHERITED_ACTIONS: extern "C" fn() = read_inherited_actions;

/// Time left to the profiled processes to exit, before killing them along with strace
const STRACE_STOP_DELAY: Duration = Duration::from_secs(5);

/// Outcome of a signal received while a command is profiled
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
enum SignalAction {
    /// Send the signal to the profiled command
    Relay,
    /// Stop the profiled command, then strace
    StopCommand,
    /// Stop the process group of the profiled command, then strace
    StopGroup,
    /// Stop strace after the profiled service
    StopStrace,
}

/// Choose the outcome of a signal from its sender
fn signal_action(
    sig: signal::Signal,
    sender: unistd::Pid,
    parent: unistd::Pid,
    parent_is_manager: bool,
) -> SignalAction {
    if !matches!(sig, signal::SIGINT | signal::SIGQUIT | signal::SIGTERM) {
        SignalAction::Relay
    } else if sender == parent && parent_is_manager {
        // The service manager sends its stop signals to the profiled command too
        SignalAction::StopStrace
    } else if sender == parent || sender == KERNEL_PID {
        SignalAction::StopGroup
    } else {
        SignalAction::StopCommand
    }
}

/// Stop strace after the profiled command
fn stop_after_command(st: &strace::Strace, manager_stopping: &AtomicBool) -> anyhow::Result<()> {
    st.wait_command()?;
    st.signal_group(signal::SIGTERM)?;
    sleep(STRACE_STOP_DELAY);
    // The service manager may be stopping the service by now
    if !manager_stopping.load(Ordering::Relaxed) {
        st.stop();
    }
    Ok(())
}

/// Stop strace after the profiled service
fn stop_after_service(st: &strace::Strace) -> anyhow::Result<()> {
    const CHECK_INTERVAL: Duration = Duration::from_millis(100);

    let dir = unit_cgroup_dir(&cgroup_membership()?)?;
    while holds_traced_process(&dir)? {
        sleep(CHECK_INTERVAL);
    }
    st.stop();
    Ok(())
}

/// Relay signals to the profiled command or stop its profiling, until reading them fails
fn handle_signals(
    signals: &signalfd::SignalFd,
    parent: unistd::Pid,
    parent_is_manager: bool,
    st: &Arc<strace::Strace>,
) -> anyhow::Result<()> {
    let manager_stopping = Arc::new(AtomicBool::new(false));
    while let Some(info) = signals.read_signal().context("Failed to read signal")? {
        let sig = signal::Signal::try_from(i32::try_from(info.ssi_signo)?)?;
        let sender = unistd::Pid::from_raw(i32::try_from(info.ssi_pid)?);
        log::info!("Got signal {sig} from process {sender}");
        let log_relay_error = |relayed: anyhow::Result<()>| {
            if let Err(err) = relayed {
                log::error!("Failed to relay signal {sig}: {err:#}");
            }
        };
        match signal_action(sig, sender, parent, parent_is_manager) {
            SignalAction::Relay => log_relay_error(st.signal_command(sig)),
            SignalAction::StopCommand => {
                log_relay_error(st.signal_command(sig));
                // The sender may wait for our exit, which the processes outliving the command delay
                let st = Arc::clone(st);
                let manager_stopping = Arc::clone(&manager_stopping);
                thread::spawn(move || {
                    if let Err(err) = stop_after_command(&st, &manager_stopping) {
                        log::error!("Failed to stop the processes outliving the command: {err:#}");
                    }
                });
            }
            SignalAction::StopGroup => {
                log_relay_error(st.signal_group(sig));
                sleep(STRACE_STOP_DELAY);
                st.stop();
            }
            SignalAction::StopStrace => {
                if manager_stopping.swap(true, Ordering::Relaxed) {
                    // Second signal, sent after the `ExecStopPost=` commands
                    st.stop();
                } else {
                    let st = Arc::clone(st);
                    thread::spawn(move || {
                        if let Err(err) = stop_after_service(&st) {
                            log::error!("Failed to wait for the processes of the service: {err:#}");
                        }
                    });
                }
            }
        }
    }
    Ok(())
}

/// End the current process as a command did, with the same exit code, or by the same signal if possible
fn end_as_command(status: ExitStatus) -> anyhow::Result<Infallible> {
    if let Some(code) = status.code() {
        process::exit(code);
    }
    let sig_number = status
        .signal()
        .with_context(|| format!("Unexpected status of the profiled command: {status:?}"))?;
    let sig = signal::Signal::try_from(sig_number)?;
    // Only the core dump of the command is relevant
    prctl::set_dumpable(false).context("Failed to disable core dumps")?;
    // The action of `SIGKILL` cannot be set
    if sig != signal::SIGKILL {
        // SAFETY: the default action runs no handler
        unsafe { signal::signal(sig, signal::SigHandler::SigDfl) }
            .with_context(|| format!("Failed to restore the default action of {sig}"))?;
    }
    signal::raise(sig).with_context(|| format!("Failed to raise {sig}"))?;
    signal::SigSet::from(sig)
        .thread_unblock()
        .with_context(|| format!("Failed to unblock {sig}"))?;
    // The init process of a PID namespace ignores the signals it sends itself
    process::exit(128 + sig_number)
}

/// Continue in a child process; end the parent with the command status written to the returned pipe
///
/// No other thread may run, as the child would not have it
fn fork_until_status() -> anyhow::Result<io::PipeWriter> {
    let (mut reader, writer) = io::pipe().context("Failed to create pipe")?;
    // SAFETY: the process has a single thread, so the child can call any function
    match unsafe { unistd::fork() }.context("Failed to fork")? {
        unistd::ForkResult::Parent { .. } => {
            // Leave the child as the only writer, for the read to fail if it exits early
            drop(writer);
            let mut status = [0; size_of::<i32>()];
            reader
                .read_exact(&mut status)
                .context("Failed to read the status of the profiled command")?;
            match end_as_command(ExitStatus::from_raw(i32::from_ne_bytes(status)))? {}
        }
        unistd::ForkResult::Child => Ok(writer),
    }
}

/// Wait for the profiled command to exit and write its status to a pipe
fn send_command_status(st: &strace::Strace, mut writer: io::PipeWriter) -> anyhow::Result<()> {
    let status = st.wait_command()?;
    writer
        .write_all(&status.into_raw().to_ne_bytes())
        .context("Failed to write to pipe")
}

/// Read the `/proc/PID/cgroup` content of the current process
fn cgroup_membership() -> anyhow::Result<String> {
    const PATH: &str = "/proc/self/cgroup";
    fs::read_to_string(PATH).with_context(|| format!("Failed to read {PATH:?}"))
}

/// Find a service's control group directory from the `/proc/PID/cgroup` content of one of its processes
fn unit_cgroup_dir(membership: &str) -> anyhow::Result<PathBuf> {
    let path = membership
        .lines()
        .find_map(|l| l.strip_prefix("0::/"))
        .with_context(|| format!("Unexpected control group membership {membership:?}"))?;
    let unit_path = Path::new(path)
        .ancestors()
        .find(|p| p.extension().is_some_and(|e| e == "service"))
        // In a control group namespace, the control group of the service is the root
        .unwrap_or(Path::new(""));
    Ok(Path::new("/sys/fs/cgroup").join(unit_path))
}

/// Tell whether a control group directory, or any directory below it, holds a traced process
fn holds_traced_process(dir: &Path) -> anyhow::Result<bool> {
    let procs_path = dir.join("cgroup.procs");
    let pids = fs::read_to_string(&procs_path)
        .with_context(|| format!("Failed to read {procs_path:?}"))?;
    for pid in pids.lines() {
        let proc_dir = Path::new("/proc").join(pid);
        match fs::read_to_string(proc_dir.join("status")) {
            Ok(status) if status.lines().any(|l| l == "TracerPid:\t0") => (),
            Ok(_) => return Ok(true),
            // Any process may exit in the meantime
            Err(err) if proc_dir.try_exists()? => {
                return Err(err).with_context(|| format!("Failed to read status of process {pid}"));
            }
            Err(_) => (),
        }
    }
    for entry in fs::read_dir(dir).with_context(|| format!("Failed to list {dir:?}"))? {
        let entry = entry.with_context(|| format!("Failed to list {dir:?}"))?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let sub_dir = entry.path();
        match holds_traced_process(&sub_dir) {
            Ok(true) => return Ok(true),
            // Any sub-control-group may be removed in the meantime
            Err(err) if sub_dir.try_exists()? => return Err(err),
            Ok(false) | Err(_) => (),
        }
    }
    Ok(false)
}

/// Find a service's control group directory from the `/proc/PID/cgroup` content of a control command started after its
/// main process
fn service_cgroup_dir(membership: &str) -> Option<PathBuf> {
    membership
        .lines()
        // The service manager runs such a command in a sub-control-group of a service with delegation
        .find_map(|l| l.strip_prefix("0::/")?.strip_suffix("/.control"))
        .map(|path| Path::new("/sys/fs/cgroup").join(path))
}

/// Move the profiling processes from a service's control group directory to a sub-control-group
fn move_profiling_processes(dir: &Path) -> anyhow::Result<()> {
    let sub_dir = dir.join("shh-profile");
    fs::create_dir(&sub_dir)
        .with_context(|| format!("Failed to create control group {sub_dir:?}"))?;
    let [procs_path, sub_procs_path] = [dir, &sub_dir].map(|d| d.join("cgroup.procs"));
    let pids = fs::read_to_string(&procs_path)
        .with_context(|| format!("Failed to read {procs_path:?}"))?;
    for pid in pids.lines() {
        let proc_dir = Path::new("/proc").join(pid);
        let moved = fs::read_to_string(proc_dir.join("status")).and_then(|status| {
            // strace follows every other process of the service
            if status.lines().any(|l| l == "TracerPid:\t0") {
                fs::write(&sub_procs_path, pid)?;
            }
            Ok(())
        });
        // Any process may exit in the meantime
        if let Err(err) = moved
            && proc_dir.try_exists()?
        {
            return Err(err).with_context(|| format!("Failed to move process {pid}"));
        }
    }
    Ok(())
}

/// Read the privileges of the current process
fn process_privileges() -> anyhow::Result<systemd::ProcessPrivileges> {
    Ok(systemd::ProcessPrivileges {
        root: unistd::geteuid().is_root(),
        no_new_privs: prctl::get_no_new_privs().context("Failed to read no_new_privs flag")?,
    })
}

/// Find the first executed file that may grant privileges, if tracing it in a system instance voids them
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

/// Fill `INHERITED_ACTIONS` with the current actions
///
/// Runs before the Rust runtime is set up: only call `libc` and atomics here
extern "C" fn read_inherited_actions() {
    for (sig, inherited) in &INHERITED_ACTIONS {
        let mut action = MaybeUninit::<libc::sigaction>::uninit();
        // SAFETY: a null new action changes nothing, and `action` is valid for writes
        if unsafe { libc::sigaction(*sig as libc::c_int, ptr::null(), action.as_mut_ptr()) } == 0 {
            // SAFETY: the call succeeded, and initialized `action`
            let action = unsafe { action.assume_init() };
            inherited.store(action.sa_sigaction, Ordering::Relaxed);
        }
    }
}

/// List signals in `INHERITED_ACTIONS` that were ignored at startup
fn inherited_ignored_signals() -> anyhow::Result<Vec<signal::Signal>> {
    let mut ignored = Vec::new();
    for (sig, inherited) in &INHERITED_ACTIONS {
        match inherited.load(Ordering::Relaxed) {
            libc::SIG_ERR => anyhow::bail!("Inherited action of {sig} was not read"),
            libc::SIG_IGN => ignored.push(*sig),
            _ => {}
        }
    }
    Ok(ignored)
}

/// Build the `shh exec` prefix for the profiled command
fn launcher_args(
    drop_caps: &[cl::TracerCapability],
    ignored_signals: &[signal::Signal],
    argv0: Option<&OsStr>,
) -> anyhow::Result<Vec<OsString>> {
    let shh_bin = env::current_exe().context("Failed to get current executable path")?;
    let mut args = vec![shh_bin.into_os_string(), "exec".into()];
    if !drop_caps.is_empty() {
        args.extend(["--drop-caps".into(), drop_caps.iter().join(",").into()]);
    }
    if !ignored_signals.is_empty() {
        args.extend([
            "--ignore-signals".into(),
            ignored_signals.iter().join(",").into(),
        ]);
    }
    if let Some(argv0) = argv0 {
        args.push([OsStr::new("--argv0"), argv0].join(OsStr::new("=")));
    }
    args.push("--".into());
    Ok(args)
}

/// Replace the current process with a program, started with `argv0` when given, after removing capabilities from its
/// inheritable and ambient sets, ignoring `ignored_signals`, and giving `SIGALRM` and `SIGPIPE` their default action
/// otherwise
fn exec_profiled(
    caps: &[cl::TracerCapability],
    ignored_signals: Vec<signal::Signal>,
    argv0: Option<&OsStr>,
    program: &OsStr,
    args: &[OsString],
) -> anyhow::Result<()> {
    if !caps.is_empty() {
        let mut sets =
            rustix::thread::capabilities(None).context("Failed to read capability sets")?;
        for cap in caps {
            // Removing a capability from the inheritable set also removes it from the ambient set
            sets.inheritable.remove(match cap {
                cl::TracerCapability::SysPtrace => rustix::thread::CapabilitySet::SYS_PTRACE,
                cl::TracerCapability::DacReadSearch => {
                    rustix::thread::CapabilitySet::DAC_READ_SEARCH
                }
            });
        }
        rustix::thread::set_capabilities(None, sets).context("Failed to write capability sets")?;
    }
    let mut command = Command::new(program);
    if let Some(argv0) = argv0 {
        command.arg0(argv0);
    }
    // `exec` gives `SIGPIPE` its default action before it runs this
    // SAFETY: `signal` is async-signal-safe
    unsafe {
        command.pre_exec(move || {
            if !ignored_signals.contains(&signal::SIGALRM) {
                signal::signal(signal::SIGALRM, signal::SigHandler::SigDfl)?;
            }
            for &sig in &ignored_signals {
                signal::signal(sig, signal::SigHandler::SigIgn)?;
            }
            Ok(())
        });
    }
    Err(command.args(args).exec()).with_context(|| format!("Failed to execute {program:?}"))
}

/// Find the options compatible with all the instance profiles of a service
fn resolve_profiles(
    profiles: &[profile::InstanceProfile],
    instance_kind: &systemd::InstanceKind,
    sd_version: &systemd::SystemdVersion,
    kernel_version: &systemd::KernelVersion,
) -> anyhow::Result<Vec<systemd::OptionWithValue>> {
    let hardening_opts = profiles
        .iter()
        .map(|p| &p.hardening_opts)
        .all_equal_value()
        .map_err(|_| {
            anyhow::anyhow!("The instances were profiled with different hardening options")
        })?;

    // Build supported systemd options
    let sd_opts = systemd::build_options(&systemd::OptionContext {
        systemd_version: sd_version,
        kernel_version,
        sysctl_state: &sysctl::State::fetch()?,
        instance_kind,
        privileges: &systemd::ProcessPrivileges {
            root: profiles.iter().all(|p| p.privileges.root),
            no_new_privs: profiles.iter().all(|p| p.privileges.no_new_privs),
        },
        root: Path::new("/"),
        hardening_opts,
        unsandboxed_commands: profiles
            .iter()
            .flat_map(|p| &p.command_runs)
            .any(|r| r.unsandboxed),
    });

    // Merge actions
    let mut actions = Vec::new();
    // Actions of the sandboxed commands
    let mut sandboxed_actions = Vec::new();
    for profile in profiles {
        actions.push(summarize::ProgramAction::InstanceStart);
        sandboxed_actions.push(summarize::ProgramAction::InstanceStart);
        for run in &profile.command_runs {
            let mut command_actions = vec![summarize::ProgramAction::CommandStart];
            command_actions.extend_from_slice(&run.profile);
            if !run.unsandboxed {
                sandboxed_actions.extend_from_slice(&command_actions);
            }
            actions.append(&mut command_actions);
        }
    }
    log::debug!("{actions:?}");

    // Resolve
    let working_dirs: Vec<_> = profiles.iter().map(|p| p.working_dir.as_path()).collect();
    Ok(systemd::resolve(
        &sd_opts,
        &actions,
        &sandboxed_actions,
        &working_dirs,
        hardening_opts,
    ))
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

#[expect(clippy::too_many_lines, clippy::cognitive_complexity)]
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
        ignore_signals,
        argv0,
        program,
        args: program_args,
    } = args.action
    {
        return exec_profiled(
            &drop_caps,
            ignore_signals,
            argv0.as_deref(),
            &program,
            &program_args,
        );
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
            argv0,
            forking,
        } => {
            hardening_opts
                .validate()
                .context("Invalid command line options")?;

            let argv0 = if argv0 {
                anyhow::ensure!(command.len() > 1, "Missing argv[0] after the program");
                Some(command.remove(1))
            } else {
                None
            };

            // Both identify the process started by our parent, not the child continuing it
            let parent = unistd::getppid();
            // The service manager sets this variable to the PID of the process it starts, whose children inherit it
            let parent_is_manager =
                env::var("SYSTEMD_EXEC_PID").is_ok_and(|pid| pid == process::id().to_string());
            let status_writer = forking.then(fork_until_status).transpose()?;

            let sysctl_state = sysctl::State::fetch()?;

            // Lock the profile data file before the trace starts, for readers to wait for it
            let mut profile_output = profile_data_path
                .map(|path| profile::ProfileWriter::create(&path).map(|writer| (path, writer)))
                .transpose()?;

            // Initialize state
            let working_dir = env::current_dir().context("Failed to read current directory")?;
            let state = summarize::ProgramState::new(&working_dir, sysctl_state.ipv6_bindv6only);

            // Run strace
            command.splice(
                ..0,
                launcher_args(&drop_caps, &inherited_ignored_signals()?, argv0.as_deref())?,
            );
            let (st, strace_output) = strace::Strace::run(
                &command,
                strace_log_path,
                hardening_opts.network_firewalling,
            )
            .context("Failed to setup strace profiling")?;

            // Start signal handling thread
            // A process spawned past this point would inherit the blocked signals
            let handled_signals = signal::SigSet::from_iter(HANDLED_SIGNALS);
            handled_signals
                .thread_block()
                .context("Failed to block signals")?;
            let signals = signalfd::SignalFd::new(&handled_signals)
                .context("Failed to open signal file descriptor")?;
            let st_sig = Arc::clone(&st);
            thread::spawn(move || {
                if let Err(err) = handle_signals(&signals, parent, parent_is_manager, &st_sig) {
                    log::error!("Signal handling stopped: {err:#}");
                }
            });

            let status_thread = status_writer.map(|writer| {
                let st = Arc::clone(&st);
                thread::spawn(move || {
                    if let Err(err) = send_command_status(&st, writer) {
                        log::error!("Failed to report the status of the command: {err:#}");
                    }
                })
            });

            // Summarize actions
            let handled = summarize::handled_syscall_names();
            let logs = strace_output.log_lines(handled);
            let sink = |action: &summarize::ProgramAction| match &mut profile_output {
                Some((_, profile_writer)) => profile_writer.append(action),
                None => Ok(()),
            };
            let actions =
                summarize::summarize_with_sink(summarize::skip_launcher(logs), state, sink)
                    .context("Failed to summarize syscalls")?;
            log::debug!("{actions:?}");
            if let Some(status_thread) = status_thread {
                // The command has exited, but its status may not be written yet
                status_thread
                    .join()
                    .map_err(|_| anyhow::anyhow!("Command status thread panicked"))?;
            }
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

            // A command that never started leaves no exec in the trace, and merges as a command that did nothing
            let started = actions
                .iter()
                .any(|a| matches!(a, summarize::ProgramAction::Exec(_)));
            if let Some((path, profile_writer)) = profile_output {
                profile_writer.finish()?;
                log::info!("Profile data written into {path:?}");
            } else if started {
                // Resolve
                let sd_opts = systemd::build_options(&systemd::OptionContext {
                    systemd_version: &sd_version,
                    kernel_version: &kernel_version,
                    sysctl_state: &sysctl_state,
                    instance_kind: &instance.instance,
                    privileges: &privileges,
                    root: Path::new("/"),
                    hardening_opts: &hardening_opts,
                    unsandboxed_commands: false,
                });
                let resolved_opts = systemd::resolve(
                    &sd_opts,
                    &actions,
                    &actions,
                    &[&working_dir],
                    &hardening_opts,
                );

                // Report
                systemd::report_options(resolved_opts);
            }
            anyhow::ensure!(started, "The profiled command never started");
            end_as_command(st.wait_command()?)?;
        }
        cl::Action::MoveProfilingProcesses => {
            let membership = cgroup_membership()?;
            let dir = service_cgroup_dir(&membership)
                .with_context(|| format!("Unexpected control group membership {membership:?}"))?;
            move_profiling_processes(&dir)?;
        }
        cl::Action::MergeProfileData {
            instance,
            hardening_opts,
            output_path,
            paths,
        } => {
            hardening_opts
                .validate()
                .context("Invalid command line options")?;

            // An instance that ran no start command while profiled has only optional command profiles
            let required_exist = paths
                .iter()
                .filter(|p| !p.optional)
                .map(|p| {
                    p.path
                        .try_exists()
                        .with_context(|| format!("Failed to access {path:?}", path = p.path))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            if !required_exist.is_empty() && !required_exist.contains(&true) {
                log::info!(
                    "No required profile data, the service instance ran no start command while profiled"
                );
                return Ok(());
            }

            // The service manager signals the commands of a service whose stop times out, while its profiles may still be
            // written
            signal::SigSet::all()
                .thread_block()
                .context("Failed to block signals")?;
            // The service manager then kills the processes left, `shh run` included
            let stop_timed_out = env::var_os("SERVICE_RESULT").is_some_and(|r| r == "timeout");

            // Load and merge profile data
            let mut read_paths = Vec::new();
            let mut command_runs = Vec::new();
            for cl::ProfileDataPath {
                path,
                unsandboxed,
                optional,
            } in paths
            {
                let profile = if let Some(profile) = profile::read(&path, stop_timed_out)? {
                    log::debug!("Read profile data file {path:?}");
                    read_paths.push(path);
                    profile
                } else {
                    anyhow::ensure!(optional, "Missing profile data file {path:?}");
                    Vec::new()
                };
                command_runs.push(profile::ServiceCommandRun {
                    unsandboxed,
                    profile,
                });
            }
            let instance_profile = profile::InstanceProfile {
                hardening_opts,
                working_dir: env::current_dir().context("Failed to read current directory")?,
                privileges: process_privileges()?,
                command_runs,
            };

            if let Some(path) = output_path {
                instance_profile.write(&path)?;
            } else {
                // Resolve and report
                systemd::report_options(resolve_profiles(
                    &[instance_profile],
                    &instance.instance,
                    &sd_version,
                    &kernel_version,
                )?);
            }

            // Remove profile data files
            for path in read_paths {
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
            let instances = service.instances()?;
            service
                .add_profile_fragment(&hardening_opts, &instances)
                .context("Failed to write systemd unit profiling fragment")?;
            if no_restart {
                log::warn!(
                    "Profiling config will only be applied when systemd config is reloaded, and service restarted"
                );
            } else {
                service
                    .reload_unit_config()
                    .context("Failed to reload systemd config")?;
                service.action("restart", &instances, false)?;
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
            anyhow::ensure!(
                service.is_profiled()?,
                "The service has no profiling config, or systemd has not loaded it"
            );
            let instances = service.instances()?;
            // Check for failures before stopping the service
            for instance in &instances {
                anyhow::ensure!(
                    !instance.is_restarting()?,
                    "{unit_name} is still restarting, retry once it is profiled",
                    unit_name = instance.unit_name()
                );
                let exit_result = instance
                    .property("Result")
                    .context("Failed to get service result")?;
                // A skipped start leaves the profile of an earlier one
                anyhow::ensure!(
                    matches!(exit_result.as_str(), "success" | "exec-condition"),
                    "{unit_name} failed while profiled with result {exit_result:?}, see its error output",
                    unit_name = instance.unit_name()
                );
            }
            service.action("stop", &instances, true)?;
            let profiles = service.read_profiles(&instances).context(
                "Failed to read profiles, see the error output of the service if it was started since start-profile",
            )?;
            let resolved_opts =
                resolve_profiles(&profiles, &service.instance, &sd_version, &kernel_version)
                    .context("Failed to resolve options")?;
            service
                .remove_profile_fragment()
                .context("Failed to remove systemd unit profiling fragment")?;
            if !resolved_opts.is_empty() {
                let rendered_opts = resolved_opts.iter().join("\n");
                log::info!("Resolved systemd options:\n{rendered_opts}");
                if apply {
                    let fragment_path = service
                        .add_hardening_fragment(&rendered_opts)
                        .context("Failed to write systemd unit hardening fragment")?;
                    if edit {
                        edit_file(&fragment_path).with_context(|| {
                            format!("Failed to edit generated fragment {fragment_path:?}")
                        })?;
                    }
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
            for instance in &instances {
                instance
                    .reset_failed()
                    .context("Failed to reset restart count")?;
            }
            if !no_restart {
                service.action("start", &instances, false)?;
            }
        }
        cl::Action::Service(cl::ServiceAction::Reset { service }) => {
            let service = systemd::Service::new(&service.name, service.instance.instance)?;
            let _ = service.remove_profile_fragment();
            let _ = service.remove_hardening_fragment();
            service
                .reload_unit_config()
                .context("Failed to reload systemd config")?;
            let _ = service.action("try-restart", &service.instances()?, true);
        }
        cl::Action::ListSystemdOptions => {
            println!("# Supported systemd options\n");
            // Describe every option profiling can generate, whatever its arguments
            let mut sd_opts = systemd::build_options(&systemd::OptionContext {
                systemd_version: &sd_version,
                kernel_version: &kernel_version,
                sysctl_state: &sysctl::State::all(),
                instance_kind: &systemd::InstanceKind::System,
                privileges: &systemd::ProcessPrivileges::ROOT,
                root: Path::new("/"),
                hardening_opts: &cl::HardeningOptions::strict(),
                unsandboxed_commands: false,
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
    use std::io::BufRead as _;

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

    #[test]
    fn resolve_profiles_mixed_privileges() {
        // The option voids the privileges an exec grants, which a single instance may need
        let root = (true, false);
        let no_new_privs = (false, true);
        let unprivileged = (false, false);
        for (instances, expected) in [
            ([root, root], ["LockPersonality=true"].as_slice()),
            ([root, unprivileged], &[]),
            ([unprivileged, no_new_privs], &[]),
        ] {
            let profiles = instances.map(|privileges| profile::InstanceProfile {
                hardening_opts: cl::HardeningOptions {
                    systemd_options: Some(vec!["LockPersonality".to_owned()]),
                    ..cl::HardeningOptions::standard()
                },
                working_dir: "/".into(),
                privileges: systemd::ProcessPrivileges {
                    root: privileges.0,
                    no_new_privs: privileges.1,
                },
                command_runs: vec![profile::ServiceCommandRun {
                    unsandboxed: false,
                    profile: vec![summarize::ProgramAction::ExecGrantingPrivileges(
                        "/usr/bin/su".into(),
                    )],
                }],
            });
            let options = resolve_profiles(
                &profiles,
                &systemd::InstanceKind::System,
                &systemd::SystemdVersion::new(254, 0),
                &systemd::KernelVersion::new(6, 4, 0),
            )
            .unwrap();
            assert_eq!(
                options.iter().map(ToString::to_string).collect::<Vec<_>>(),
                expected
            );
        }
    }

    #[test]
    fn service_cgroup_dir_from_membership() {
        for (membership, dir) in [
            (
                "0::/system.slice/a.service/.control\n",
                Some("/sys/fs/cgroup/system.slice/a.service"),
            ),
            ("0::/system.slice/a.service\n", None),
            ("1:name=systemd:/a.service/.control\n", None),
        ] {
            assert_eq!(service_cgroup_dir(membership), dir.map(PathBuf::from));
        }
    }

    #[test]
    fn unit_cgroup_dir_from_membership() {
        for (membership, dir) in [
            (
                "0::/system.slice/a.service\n",
                "/sys/fs/cgroup/system.slice/a.service",
            ),
            (
                "0::/system.slice/a.service/shh-profile\n",
                "/sys/fs/cgroup/system.slice/a.service",
            ),
            (
                "0::/user.slice/user@1000.service/app.slice/b.service/x/y\n",
                "/sys/fs/cgroup/user.slice/user@1000.service/app.slice/b.service",
            ),
            // In a control group namespace
            ("0::/\n", "/sys/fs/cgroup"),
            ("0::/sub\n", "/sys/fs/cgroup"),
        ] {
            assert_eq!(unit_cgroup_dir(membership).unwrap(), PathBuf::from(dir));
        }
        assert!(unit_cgroup_dir("1:name=systemd:/a.service\n").is_err());
    }

    #[test]
    fn traced_process_left_in_tree() {
        let mut exited = Command::new("true").spawn().unwrap();
        exited.wait().unwrap();
        let mut strace = Command::new("strace")
            .args(["--kill-on-exit", "-o", "/dev/null"])
            .args(["sh", "-c", "echo $$; exec cat"])
            .stdin(process::Stdio::piped())
            .stdout(process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut traced_pid = String::new();
        io::BufReader::new(strace.stdout.take().unwrap())
            .read_line(&mut traced_pid)
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let sub_dir = dir.path().join("a/b");
        fs::create_dir_all(&sub_dir).unwrap();
        let untraced_pids = format!("{}\n{}\n", strace.id(), exited.id());
        for cgroup_dir in sub_dir.ancestors().take(3) {
            fs::write(cgroup_dir.join("cgroup.procs"), &untraced_pids).unwrap();
        }
        assert!(!holds_traced_process(dir.path()).unwrap());

        fs::write(
            sub_dir.join("cgroup.procs"),
            format!("{untraced_pids}{traced_pid}"),
        )
        .unwrap();
        assert!(holds_traced_process(dir.path()).unwrap());
        strace.wait().unwrap();

        fs::remove_file(sub_dir.join("cgroup.procs")).unwrap();
        assert!(holds_traced_process(dir.path()).is_err());
    }

    #[test]
    fn move_profiling_processes_exited_or_failed() {
        let mut exited = Command::new("true").spawn().unwrap();
        exited.wait().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let procs_path = dir.path().join("cgroup.procs");
        let own_pid = process::id().to_string();
        fs::write(&procs_path, format!("{}\n{own_pid}\n", exited.id())).unwrap();
        move_profiling_processes(dir.path()).unwrap();
        let sub_dir = dir.path().join("shh-profile");
        assert_eq!(
            fs::read_to_string(sub_dir.join("cgroup.procs")).unwrap(),
            own_pid
        );

        // An entry of `/proc` that stays, without a process status
        fs::remove_dir_all(&sub_dir).unwrap();
        fs::write(&procs_path, "sys\n").unwrap();
        assert_eq!(
            move_profiling_processes(dir.path())
                .unwrap_err()
                .to_string(),
            "Failed to move process sys"
        );
    }

    #[test]
    fn launcher_args_ignored_signals() {
        for (ignored_signals, expected) in [
            (&[][..], &["exec", "--"][..]),
            (
                &[signal::SIGPIPE, signal::SIGALRM],
                &["exec", "--ignore-signals", "SIGPIPE,SIGALRM", "--"],
            ),
        ] {
            assert_eq!(
                launcher_args(&[], ignored_signals, None).unwrap()[1..],
                *expected
            );
        }
    }

    #[test]
    fn unread_inherited_action() {
        for (sig, action) in &INHERITED_ACTIONS {
            let saved = action.swap(libc::SIG_ERR, Ordering::Relaxed);
            let result = inherited_ignored_signals();
            action.store(saved, Ordering::Relaxed);
            assert_eq!(
                result.unwrap_err().to_string(),
                format!("Inherited action of {sig} was not read")
            );
        }
    }

    #[test]
    fn signal_action_by_sender() {
        let parent = unistd::Pid::from_raw(1);
        let other = unistd::Pid::from_raw(2);
        for sig in [signal::SIGINT, signal::SIGQUIT, signal::SIGTERM] {
            for (sender, parent_is_manager, action) in [
                (parent, true, SignalAction::StopStrace),
                (parent, false, SignalAction::StopGroup),
                (KERNEL_PID, true, SignalAction::StopGroup),
                (KERNEL_PID, false, SignalAction::StopGroup),
                (other, true, SignalAction::StopCommand),
                (other, false, SignalAction::StopCommand),
            ] {
                assert_eq!(
                    signal_action(sig, sender, parent, parent_is_manager),
                    action
                );
            }
        }
        for sender in [parent, KERNEL_PID, other] {
            assert_eq!(
                signal_action(signal::SIGHUP, sender, parent, true),
                SignalAction::Relay
            );
        }
    }
}
