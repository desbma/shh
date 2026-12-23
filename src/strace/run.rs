//! Strace invocation code

use std::{
    collections::HashSet,
    env,
    ffi::OsString,
    fs::File,
    io::{self, BufReader, IsTerminal as _},
    os::unix::process::CommandExt as _,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

use anyhow::Context as _;
use nix::{
    sys::{signal, stat::Mode, wait},
    unistd,
};

use crate::strace::{STRACE_BIN, parser::LogParser};

/// Syscalls failed on purpose in the traced program, with their error
pub(crate) const INJECTED_FAILURES: &[(&str, &str)] = &[("io_uring_setup", "EPERM")];

pub(crate) struct Strace {
    /// Profiled command, strace being its grandchild
    command: Child,
    /// Pipe path
    pipe_path: tempfile::NamedTempFile<()>,
    /// Strace log mirror path
    log_path: Option<PathBuf>,
}

impl Strace {
    /// Start tracing a command, decoding the addresses of its sockets if `decode_sockets` is set
    pub(crate) fn run(
        command: &[OsString],
        log_path: Option<PathBuf>,
        decode_sockets: bool,
    ) -> anyhow::Result<Self> {
        // Create named pipe in runtime directory or a temp dir
        let mut pipe_path_builder = tempfile::Builder::new();
        pipe_path_builder.prefix("strace_").suffix(".pipe");
        let pipe_path = if let Some(runtime_dir) =
            env::var_os("RUNTIME_DIRECTORY").and_then(|rd| env::split_paths(&rd).last())
        {
            pipe_path_builder.make_in(runtime_dir, Self::make_pipe)
        } else {
            pipe_path_builder.make(Self::make_pipe)
        }
        .context("Failed to create strace named pipe")?;

        // By default an injection replaces the call with an invalid syscall number, for which a seccomp filter may kill
        // the process
        let injections = INJECTED_FAILURES
            .iter()
            .map(|(syscall, errno)| format!("--inject={syscall}:error={errno}:syscall=getpid"));

        // Start process
        let child = Command::new(STRACE_BIN)
            .process_group(0) // set dedicated process group for easy signal handling, without affecting the shh process
            .args([
                "--daemonize=grandchild",
                "--kill-on-exit",
                "--relative-timestamps",
                "--follow-forks",
                // Request PID translations into the namespace used by strace's line prefixes
                "--decode-pids=pidns",
                // `detached` prints the start of a successful exec by a thread other than its process leader
                "--status=successful,failed,detached",
                // Narrow the messages suppressed for a command traced into a file, `attach,personality` by default,
                // to show the ABI switches of a process
                "--quiet=attach",
                "--strings-in-hex=all",
                // Capture mount option strings: full `FSCONFIG_SET_STRING` values (kernel limit: 256 bytes including
                // the NUL), and `mount` data up to the limit
                "--string-limit=1024",
                // Despite this, some structs are still truncated
                "-e",
                "abbrev=none",
                // "-e",
                // "read=all",
                // "-e",
                // "write=all",
                "-e",
                if decode_sockets {
                    "decode-fds=path,socket,pidfd"
                } else {
                    "decode-fds=path,pidfd"
                },
                "--output-append-mode",
                "-o",
                #[expect(clippy::unwrap_used)]
                pipe_path.path().to_str().unwrap(),
            ])
            .args(injections)
            .arg("--")
            .args(command)
            .env("LANG", "C") // avoids locale side effects
            // Reading a terminal from the process group of strace, in the background, would stop the command
            .stdin(if io::stdin().is_terminal() {
                Stdio::null()
            } else {
                Stdio::inherit()
            })
            .spawn()
            .context("Failed to start strace")?;

        Ok(Self {
            command: child,
            pipe_path,
            log_path,
        })
    }

    fn make_pipe(path: &Path) -> io::Result<()> {
        unistd::mkfifo(path, Mode::S_IRUSR | Mode::S_IWUSR).map_err(Into::into)
    }

    pub(crate) fn stop(&self) {
        // Strace runs with `--daemonize=grandchild`, so we do not know its pid, but because we have started the command
        // with a unique process group, which strace belongs to, we can still reliably kill strace.
        // Strace also runs with `--kill-on-exit` so the subtree will be reliably killed even if the tracee created
        // another process group (sshd does this).
        // Ignore errors because it may have already naturally stopped
        let _ = self.signal_group(signal::SIGKILL);
    }

    /// PID of the profiled command, and of its process group
    #[expect(clippy::cast_possible_wrap)]
    fn command_pid(&self) -> unistd::Pid {
        unistd::Pid::from_raw(self.command.id() as i32)
    }

    /// Send a signal to the process group of the profiled command
    pub(crate) fn signal_group(&self, sig: signal::Signal) -> anyhow::Result<()> {
        signal::killpg(self.command_pid(), sig)
            .context("Failed to signal the process group of the profiled command")
    }

    /// Wait for the profiled command to exit, leaving it unreaped, and return its exit code, or 128 plus the number of
    /// the signal that killed it
    pub(crate) fn wait_command(&self) -> anyhow::Result<i32> {
        let status = wait::waitid(
            wait::Id::Pid(self.command_pid()),
            wait::WaitPidFlag::WEXITED | wait::WaitPidFlag::WNOWAIT,
        )
        .context("Failed to wait for the profiled command")?;
        match status {
            wait::WaitStatus::Exited(_, code) => Ok(code),
            wait::WaitStatus::Signaled(_, sig, _) => Ok(128 + sig as i32),
            _ => anyhow::bail!("Unexpected status of the profiled command: {status:?}"),
        }
    }

    /// Send a signal to the profiled command, unless it has exited
    pub(crate) fn signal_command(&self, sig: signal::Signal) -> anyhow::Result<()> {
        let pid = self.command_pid();
        // Leave an exited command unreaped, for its pid not to be reused
        let status = wait::waitid(
            wait::Id::Pid(pid),
            wait::WaitPidFlag::WEXITED | wait::WaitPidFlag::WNOHANG | wait::WaitPidFlag::WNOWAIT,
        )
        .context("Failed to read the status of the profiled command")?;
        if status == wait::WaitStatus::StillAlive {
            signal::kill(pid, sig).context("Failed to signal the profiled command")?;
        } else {
            log::warn!("Signal {sig} not relayed, the profiled command has exited");
        }
        Ok(())
    }

    pub(crate) fn log_lines(
        &self,
        handled_syscalls: HashSet<&'static str>,
    ) -> anyhow::Result<LogParser> {
        let reader = BufReader::new(File::open(self.pipe_path.path())?);
        LogParser::new(Box::new(reader), self.log_path.as_deref(), handled_syscalls)
    }
}

impl Drop for Strace {
    fn drop(&mut self) {
        let _ = self.command.kill();
        let _ = self.command.wait();
    }
}
