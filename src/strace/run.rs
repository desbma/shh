//! Strace invocation

use std::{
    collections::HashSet,
    env,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, BufReader, IsTerminal as _},
    os::{
        fd::AsRawFd as _,
        unix::process::{CommandExt as _, ExitStatusExt as _},
    },
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    sync::Arc,
    thread,
};

use anyhow::Context as _;
use nix::{
    sys::{signal, wait},
    unistd,
};

use crate::strace::{STRACE_BIN, parser::LogParser};

/// Syscalls failed on purpose in the traced program, with their error
pub(crate) const INJECTED_FAILURES: &[(&str, &str)] = &[("io_uring_setup", "EPERM")];

pub(crate) struct Strace {
    /// Profiled command, strace being its grandchild
    command: Child,
}

impl Strace {
    /// Start tracing a command, decoding the addresses of its sockets if `decode_sockets` is set
    ///
    /// The command starts with `SIGALRM` ignored and the default action of `SIGPIPE`, and has to restore the actions
    /// this process was started with
    pub(crate) fn run(
        command: &[OsString],
        log_path: Option<PathBuf>,
        decode_sockets: bool,
    ) -> anyhow::Result<(Arc<Self>, StraceOutput)> {
        let log = log_path
            .map(|path| {
                File::options()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .with_context(|| format!("Failed to open strace log {path:?}"))
            })
            .transpose()?;

        let (reader, writer) = io::pipe().context("Failed to create strace pipe")?;
        // `/proc` may show the PIDs of a parent PID namespace
        let output_path = fs::canonicalize("/proc/self/fd")
            .context("Failed to resolve file descriptor directory")?
            .join(writer.as_raw_fd().to_string());

        // By default an injection replaces the call with an invalid syscall number, for which a seccomp filter may kill
        // the process
        let injections = INJECTED_FAILURES
            .iter()
            .map(|(syscall, errno)| format!("--inject={syscall}:error={errno}:syscall=getpid"));

        // Without `=`, the option unsets the variable
        let locale_option = OsStr::new("--env=LC_ALL");
        let command_locale = match env::var_os("LC_ALL") {
            Some(locale) => [locale_option, &locale].join(OsStr::new("=")),
            None => locale_option.to_os_string(),
        };

        let mut strace = Command::new(STRACE_BIN);
        // strace would otherwise kill the command if its tracer takes over 3 s to attach
        // SAFETY: `signal` is async-signal-safe
        unsafe {
            strace.pre_exec(|| {
                signal::signal(signal::SIGALRM, signal::SigHandler::SigIgn)?;
                Ok(())
            });
        }

        // Start process
        let child = strace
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
                "-o",
            ])
            // strace closes its output in the traced command only if it opened that output by path
            .arg(output_path)
            .args(injections)
            .arg(command_locale)
            .arg("--")
            .args(command)
            // Strace writes translated error descriptions, which may not be valid UTF-8
            .env("LC_ALL", "C")
            // Reading a terminal from the process group of strace, in the background, would stop the command
            .stdin(if io::stdin().is_terminal() {
                Stdio::null()
            } else {
                Stdio::inherit()
            })
            .spawn()
            .context("Failed to start strace")?;

        let st = Arc::new(Self { command: child });
        let output = StraceOutput {
            st: Arc::clone(&st),
            reader,
            writer,
            log,
        };
        Ok((st, output))
    }

    pub(crate) fn stop(&self) {
        // Strace runs with `--daemonize=grandchild`, so we do not know its pid, but because we have started the command
        // with a unique process group, which strace belongs to, we can still reliably kill strace.
        // Strace also runs with `--kill-on-exit` so the subtree will be reliably killed even if the tracee created
        // another process group (sshd does this).
        log::info!("Stopping strace");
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

    /// Wait for the profiled command to exit, leaving it unreaped
    pub(crate) fn wait_command(&self) -> anyhow::Result<ExitStatus> {
        let status = wait::waitid(
            wait::Id::Pid(self.command_pid()),
            wait::WaitPidFlag::WEXITED | wait::WaitPidFlag::WNOWAIT,
        )
        .context("Failed to wait for the profiled command")?;
        match status {
            wait::WaitStatus::Exited(_, code) => Ok(ExitStatus::from_raw(code << 8)),
            wait::WaitStatus::Signaled(_, sig, _) => Ok(ExitStatus::from_raw(sig as i32)),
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
}

impl Drop for Strace {
    fn drop(&mut self) {
        let _ = self.command.kill();
        let _ = self.command.wait();
    }
}

/// Output pipe and log of a running strace
pub(crate) struct StraceOutput {
    /// Strace writing the output
    st: Arc<Strace>,
    /// Read end of the output pipe
    reader: io::PipeReader,
    /// Write end of the output pipe, to hold until strace has opened its path in `/proc`
    writer: io::PipeWriter,
    /// Strace log mirror
    log: Option<File>,
}

impl StraceOutput {
    /// Parse the output, up to the exit of strace
    pub(crate) fn log_lines(
        self,
        handled_syscalls: HashSet<&'static str>,
    ) -> LogParser<BufReader<io::PipeReader>> {
        // Once the command has exited, strace has opened the pipe or never will
        thread::spawn(move || {
            if let Err(err) = self.st.wait_command() {
                log::error!("Trace possibly cut short: {err:#}");
                self.st.stop();
            }
            drop(self.writer);
        });
        LogParser::new(BufReader::new(self.reader), self.log, handled_syscalls)
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc, time::Duration};

    use super::*;

    #[test]
    fn wait_command_status() {
        for (script, code, sig) in [
            ("exit 3", Some(3), None),
            ("kill -KILL $$", None, Some(signal::SIGKILL as i32)),
        ] {
            let st = Strace {
                command: Command::new("sh").args(["-c", script]).spawn().unwrap(),
            };
            let status = st.wait_command().unwrap();
            assert_eq!((status.code(), status.signal()), (code, sig));
        }
    }

    #[test]
    fn log_lines_command_exit_before_pipe_open() {
        let (reader, writer) = io::pipe().unwrap();
        let output = StraceOutput {
            st: Arc::new(Strace {
                command: Command::new("true").spawn().unwrap(),
            }),
            reader,
            writer,
            log: None,
        };
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || sender.send(output.log_lines(HashSet::new()).count()));
        assert_eq!(receiver.recv_timeout(Duration::from_secs(10)), Ok(0));
    }
}
