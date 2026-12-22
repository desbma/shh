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
use nix::sys::stat::Mode;

use crate::strace::{STRACE_BIN, parser::LogParser};

pub(crate) struct Strace {
    /// Strace process
    process: Child,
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
                "--",
            ])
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
            process: child,
            pipe_path,
            log_path,
        })
    }

    fn make_pipe(path: &Path) -> io::Result<()> {
        nix::unistd::mkfifo(path, Mode::S_IRUSR | Mode::S_IWUSR).map_err(Into::into)
    }

    pub(crate) fn stop(&self) {
        // Strace runs with `--deamonize=grandchild`, so will become child of the init process.
        // Consequently, the pid we have is already gone, but because we have started it with a unique process group,
        // we can still reliably kill strace.
        // Strace also runs with `--kill-on-exit` so the subtree will be reliably killed even if the tracee created
        // another process group (sshd does this).
        #[expect(clippy::cast_possible_wrap)]
        let pgid = nix::unistd::Pid::from_raw(-(self.process.id() as i32));
        // Ignore errors because it may have already naturally stopped
        let _ = nix::sys::signal::kill(pgid, nix::sys::signal::Signal::SIGKILL);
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
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
