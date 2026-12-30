//! These tests run generated options with systemd-run to ensure they are valid
//! and allow the program to execute normally

#![cfg(test)]
#![cfg(feature = "test-env-vm")]

#[cfg(test)]
use serial_test::parallel;

#[parallel(root_listing)]
mod tests {
    use std::{
        env,
        ffi::{OsStr, OsString},
        fs::{self, Permissions},
        io::{BufRead as _, BufReader, Write as _},
        iter,
        net::{TcpListener, UdpSocket},
        os::{
            fd::AsRawFd as _,
            unix::{
                self,
                fs::{MetadataExt as _, PermissionsExt as _},
                net::{UnixDatagram, UnixListener, UnixStream},
                process::ExitStatusExt as _,
            },
        },
        path::{Path, PathBuf},
        process,
        sync::{LazyLock, mpsc},
        thread,
        time::{Duration, Instant},
    };

    use assert_cmd::{
        Command,
        assert::{Assert, OutputAssertExt as _},
    };
    use nix::{
        libc,
        sys::{socket, stat},
        unistd,
    };
    use predicates::prelude::predicate;
    use serial_test::serial;

    static ALL_SHH_RUN_OPTS: LazyLock<Vec<Vec<&'static str>>> = LazyLock::new(all_shh_run_opts);
    const KERNEL_LOG_REGEX: &str = r"\[\ *[0-9]+\.[0-9]+\] ";
    /// Interval between writes of a file watched by the service
    const WRITE_INTERVAL: Duration = Duration::from_millis(100);
    /// Python script attempting to create an entry, existing or not
    const CREATE_ENTRY_SCRIPT: &str = "
import ctypes, os, stat, sys

# Values from <fcntl.h>, <stdio.h> and x86_64 <sys/syscall.h>
AT_FDCWD = -100
RENAME_NOREPLACE = 1
SYS_mknod = 133

kind, path, src, held = sys.argv[1:]
libc = ctypes.CDLL(None, use_errno=True)


def check(ret):
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), path)


if kind in ('link', 'rename'):
    open(src, 'w').close()
try:
    if kind in ('open', 'open-replace'):
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL))
    elif kind in ('mkdir', 'mkdir-p'):
        os.mkdir(path)
    elif kind == 'symlink':
        os.symlink('/dev/null', path)
    elif kind == 'link':
        os.link(src, path)
    elif kind == 'rename':
        check(libc.renameat2(AT_FDCWD, src.encode(), AT_FDCWD, path.encode(), RENAME_NOREPLACE))
    elif kind == 'mknod':
        # mknod syscall on x86_64, glibc's mkfifo calls mknodat
        check(libc.syscall(SYS_mknod, path.encode(), stat.S_IFIFO | 0o644, 0))
    elif kind == 'mkfifo':
        os.mkfifo(path)
    else:
        raise ValueError(kind)
except FileExistsError:
    if kind == 'open-replace':
        os.unlink(path)
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL))
else:
    # A held entry the service creates is one it does not see
    if held == 'held':
        sys.exit(1)
if kind == 'mkdir-p':
    open(os.path.join(path, 'file'), 'w').close()
";

    /// Python script making a syscall of a given kind on a path
    const PATH_SYSCALL_SCRIPT: &str = include_str!("path_syscall.py");

    /// Python script opening a path with `openat2` and a resolve flag, from a given working directory, after
    /// writing given files
    const OPENAT2_RESOLVE_SCRIPT: &str = "
import ctypes, os, struct, sys

# Values from <fcntl.h>, <linux/openat2.h> and x86_64 <sys/syscall.h>
AT_FDCWD = -100
RESOLVE_FLAGS = {'RESOLVE_NO_XDEV': 0x01, 'RESOLVE_IN_ROOT': 0x10}
SYS_openat2 = 437

resolve, cwd, path, *written = sys.argv[1:]
libc = ctypes.CDLL(None, use_errno=True)
for written_path in written:
    open(written_path, 'w').close()
os.chdir(cwd)
# struct open_how: flags, mode, resolve
how = struct.pack('QQQ', os.O_RDONLY, 0, RESOLVE_FLAGS[resolve])
if libc.syscall(SYS_openat2, AT_FDCWD, path.encode(), how, ctypes.c_size_t(len(how))) < 0:
    err = ctypes.get_errno()
    raise OSError(err, os.strerror(err), path)
";

    /// Python script creating directories, mounting a filesystem with options through `mount` or the new mount API,
    /// listing and unmounting it, then removing the directories
    const MOUNT_FS_SCRIPT: &str = include_str!("mount_fs.py");

    /// Python script making a mount shared through a given syscall, `move_mount` joining the peer group of another
    /// mount
    const MOUNT_SHARED_SCRIPT: &str = "
import ctypes, os, struct, sys

# Values from <fcntl.h> and <linux/mount.h>, x86_64 syscall numbers
AT_FDCWD = -100
MOVE_MOUNT_SET_GROUP = 0x100
MS_SHARED = 1 << 20
SYS_move_mount = 429
SYS_mount_setattr = 442
SYS_open_tree_attr = 467

syscall, path, group = sys.argv[1:]
libc = ctypes.CDLL(None, use_errno=True)
p = path.encode()
# struct mount_attr: attr_set, attr_clr, propagation, userns_fd
attr = struct.pack('QQQQ', 0, 0, MS_SHARED, 0)
ret = {
    'mount': lambda: libc.mount(None, p, None, ctypes.c_ulong(MS_SHARED), None),
    'mount_setattr': lambda: libc.syscall(SYS_mount_setattr, AT_FDCWD, p, 0, attr, len(attr)),
    'open_tree_attr': lambda: libc.syscall(SYS_open_tree_attr, AT_FDCWD, p, 0, attr, len(attr)),
    'move_mount': lambda: libc.syscall(SYS_move_mount, AT_FDCWD, group.encode(), AT_FDCWD, p, MOVE_MOUNT_SET_GROUP),
}[syscall]()
if ret < 0:
    err = ctypes.get_errno()
    raise OSError(err, os.strerror(err), path)
";

    /// C program making a syscall of a given kind on a path through the 32-bit x86 ABI
    const SYSCALL_32BIT_SRC: &str = include_str!("syscall_32bit.c");

    /// C program making a syscall through the compat ABI given as argument
    const COMPAT_SYSCALL_SRC: &str = include_str!("compat_syscall.c");

    /// C program attaching a shared memory segment with execute permission
    const SHMAT_EXEC_SRC: &str = include_str!("shmat_exec.c");

    /// C program sending or receiving UDP datagrams through `sendmmsg` or `recvmmsg`
    const MMSG_UDP_SRC: &str = include_str!("mmsg_udp.c");

    /// C program waiting for incoming traffic through a call naming no peer
    const RECV_UNNAMED_PEER_SRC: &str = include_str!("recv_unnamed_peer.c");

    /// C program using a socket through a copy of its descriptor
    const DUP_SOCKET_SRC: &str = include_str!("dup_socket.c");

    /// C program copying a file then executing the copy
    const COPY_EXEC_SRC: &str = include_str!("copy_exec.c");

    /// C program making then removing a directory if it cannot create an `io_uring` ring
    const IO_URING_MKDIR_SRC: &str = include_str!("io_uring_mkdir.c");

    /// Python script using sockets a parent passes to its child, or takes from it
    const PASSED_SOCKET_SCRIPT: &str = include_str!("passed_socket.py");

    /// Python script probing a process with signal 0 through a given syscall
    const SIGNAL_SCRIPT: &str = "
import ctypes, os, signal, sys

# Values from <asm-generic/siginfo.h> and x86_64 <sys/syscall.h>
SI_QUEUE = -1
SYS_tkill = 200
SYS_tgkill = 234
SYS_rt_tgsigqueueinfo = 297

syscall, pid = sys.argv[1], int(sys.argv[2])
libc = ctypes.CDLL(None, use_errno=True)
# siginfo_t of 128 bytes, starting with si_signo, si_errno and si_code
siginfo = (ctypes.c_int * 32)(signal.SIGCONT, 0, SI_QUEUE)
if syscall == 'pidfd_send_signal':
    signal.pidfd_send_signal(os.pidfd_open(pid), signal.SIGCONT)
else:
    ret = {
        'kill': lambda: libc.kill(pid, signal.SIGCONT),
        'tkill': lambda: libc.syscall(SYS_tkill, pid, signal.SIGCONT),
        'tgkill': lambda: libc.syscall(SYS_tgkill, pid, pid, signal.SIGCONT),
        'rt_sigqueueinfo': lambda: libc.sigqueue(pid, signal.SIGCONT, None),
        'rt_tgsigqueueinfo': lambda: libc.syscall(SYS_rt_tgsigqueueinfo, pid, pid, signal.SIGCONT, siginfo),
    }[syscall]()
    if ret != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), syscall)
";

    /// Python script creating then removing a huge page shared memory segment outside the root group
    const SHMGET_HUGETLB_SCRIPT: &str = "
import ctypes, os

# Values from <sys/ipc.h> and <sys/shm.h>
IPC_PRIVATE = 0
IPC_CREAT = 0o1000
IPC_RMID = 0
SHM_HUGETLB = 0o4000
SHM_NORESERVE = 0o10000

libc = ctypes.CDLL(None, use_errno=True)


def check(ret):
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return ret


# Members of the root group, the default vm.hugetlb_shm_group, need no CAP_IPC_LOCK
os.setgroups([])
os.setgid(65534)
# SHM_NORESERVE needs no huge page in the pool
shmid = check(libc.shmget(IPC_PRIVATE, 2 << 20, IPC_CREAT | SHM_HUGETLB | SHM_NORESERVE | 0o600))
check(libc.shmctl(shmid, IPC_RMID, None))
";

    /// Strace shell stub that creates the file `$STARTED` then fails before opening its output
    const FAILING_STRACE_SCRIPT: &str = "#!/bin/sh
if [ \"$1\" = --version ]
then
    echo 'strace -- version 6.6'
else
    : > \"$STARTED\"
    exit 1
fi
";

    /// Shell wrapper around the next strace in `PATH` that, when tracing a command, first writes its PID to the file
    /// `$STRACE_PID` and kills its parent
    const PARENT_KILLING_STRACE_SCRIPT: &str = "#!/bin/sh
if [ \"$1\" != --version ]
then
    echo $$ > \"$STRACE_PID\"
    while kill -KILL $PPID 2> /dev/null
    do
        sleep 0.01
    done
fi
PATH=${PATH#*:} exec strace \"$@\"
";

    /// Shell wrapper around the next strace in `PATH` that, when tracing a command, first sends itself `SIGALRM`
    const ALARMED_STRACE_SCRIPT: &str = "#!/bin/sh
if [ \"$1\" != --version ]
then
    kill -ALRM $$
fi
PATH=${PATH#*:} exec strace \"$@\"
";

    /// Python script writing the name of each signal it receives to a log file, until a stop signal and the signal
    /// following it within 1 s, if any
    const LOG_SIGNALS_SCRIPT: &str = "
import signal, sys

STOP_SIGNALS = {signal.SIGQUIT, signal.SIGTERM}
SIGNALS = STOP_SIGNALS | {signal.SIGHUP}

signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
with open(sys.argv[1], 'w', buffering=1) as log:
    print('ready', file=log)
    sig = None
    while sig not in STOP_SIGNALS:
        sig = signal.sigwait(SIGNALS)
        print(sig.name, file=log)
    if info := signal.sigtimedwait(SIGNALS, 1):
        print(signal.Signals(info.si_signo).name, file=log)
    print('done', file=log)
";

    /// Shell script logging its start, then the end of a slow stop
    const SLOW_STOP_SCRIPT: &str = r#"trap 'trap "" TERM; sleep 6; echo done >> "$0"; exit' TERM
echo ready > "$0"
sleep infinity & wait"#;

    /// Unit property giving strace the capabilities `shh service start-profile` adds
    const TRACER_CAPS_PROPERTY: &str = "AmbientCapabilities=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH";

    /// Unit property relaxing a syscall filter as `shh service start-profile` does
    const PROFILING_SYSCALL_FILTER_PROPERTY: &str = "SystemCallFilter=@debug capget capset flock getdents64 pipe2 prctl readlink readlinkat signalfd4 tgkill waitid";

    /// `shh run` arguments starting the command without the capabilities of `TRACER_CAPS_PROPERTY`
    const DROP_TRACER_CAPS_ARGS: [&str; 2] = ["--drop-caps", "sys_ptrace,dac_read_search"];

    /// Build the command making a syscall of a given kind on a path
    fn path_syscall_cmd<'a>(kind: &'a str, path: &'a Path) -> [&'a str; 5] {
        [
            "python3",
            "-c",
            PATH_SYSCALL_SCRIPT,
            kind,
            path.to_str().unwrap(),
        ]
    }

    /// Path of the tested `shh` binary
    fn shh_bin() -> String {
        env::var("CARGO_BIN_EXE_shh").unwrap_or_else(|_| env!("CARGO_BIN_EXE_shh").to_owned())
    }

    /// Write a command stub script and return a `PATH` that searches its directory first
    fn write_command_stub(dir: &Path, name: &str, script: &str) -> OsString {
        let path = dir.join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        env::join_paths(
            iter::once(dir.to_owned()).chain(env::split_paths(&env::var_os("PATH").unwrap())),
        )
        .unwrap()
    }

    /// Parse the systemd options suggested by `shh`, from an output holding nothing else
    fn suggested_options(stdout: &[u8]) -> Vec<String> {
        const START_MARKER: &str = "-------- Start of suggested service options --------";
        const END_MARKER: &str = "-------- End of suggested service options --------";
        let mut lines = str::from_utf8(stdout).unwrap().lines();
        assert_eq!(lines.next(), Some(START_MARKER));
        assert_eq!(lines.next_back(), Some(END_MARKER));
        lines.map(str::to_owned).collect()
    }

    /// Profile a command once with `shh run`, and generate systemd options from its profile with each `shh` option
    /// set, logging the set as its options are taken
    fn generate_options(
        cmd: &[&str],
        shh_opts_sets: &[Vec<&'static str>],
    ) -> impl Iterator<Item = Vec<String>> {
        generate_service_options(Path::new("."), &[cmd], &[], shh_opts_sets)
    }

    /// Profile each command of a service once with `shh run`, and generate systemd options from their merged
    /// profiles with each `shh` option set, the profiles at `unsandboxed` indices merged as those of commands run
    /// without sandboxing, both from a working directory, logging the set as its options are taken
    fn generate_service_options<'a>(
        working_dir: &Path,
        cmds: &[&[&str]],
        unsandboxed: &[usize],
        shh_opts_sets: &'a [Vec<&'static str>],
    ) -> impl Iterator<Item = Vec<String>> + use<'a> {
        let bin = shh_bin();
        let profile_dir = tempfile::tempdir().unwrap();
        let shh_cmd = |subcommand: &str| {
            let mut cmd = Command::new(&bin);
            cmd.current_dir(working_dir).arg(subcommand);
            cmd
        };
        generate_profiled_options(
            &shh_cmd,
            profile_dir.path(),
            cmds,
            unsandboxed,
            shh_opts_sets,
        )
    }

    /// Profile a command in a system service of the test user, into a directory it can write, and return, for every
    /// `shh run` option set, the user and unit properties followed by the generated options, logging the set as its
    /// options are taken
    fn generate_test_user_options(
        dir: &Path,
        cmd: &[&str],
        properties: &[&str],
        profiling_properties: &[&str],
        run_args: &[&str],
    ) -> impl Iterator<Item = Vec<String>> + use<> {
        let properties: Vec<_> = iter::once(format!("User={}", env::var("TEST_USER").unwrap()))
            .chain(properties.iter().map(|p| (*p).to_owned()))
            .collect();
        let systemd_run_args: Vec<_> = ["-G", "-q"]
            .into_iter()
            .chain(
                properties
                    .iter()
                    .map(String::as_str)
                    .chain(profiling_properties.iter().copied())
                    .flat_map(|p| ["-p", p]),
            )
            .collect();
        let bin = dir.join("shh");
        fs::copy(shh_bin(), &bin).unwrap();
        let shh_cmd = |subcommand: &str| {
            let run = subcommand == "run";
            let mut systemd_run_cmd = Command::new("systemd-run");
            systemd_run_cmd
                .arg(if run { "--wait" } else { "-P" })
                .args(&systemd_run_args)
                .arg("--")
                .arg(&bin)
                .arg(subcommand)
                .args(if run { run_args } else { &[] });
            systemd_run_cmd
        };
        generate_profiled_options(&shh_cmd, dir, &[cmd], &[], &ALL_SHH_RUN_OPTS)
            .map(move |sd_opts| properties.iter().cloned().chain(sd_opts).collect())
    }

    /// Profile each command once with `shh run` into a directory, and generate systemd options from their merged
    /// profiles with each `shh` option set, the profiles at `unsandboxed` indices merged as those of commands run
    /// without sandboxing, running `shh` subcommands through `shh_cmd`, logging the set as its options are taken
    fn generate_profiled_options<'a>(
        shh_cmd: &dyn Fn(&str) -> Command,
        profile_dir: &Path,
        cmds: &[&[&str]],
        unsandboxed: &[usize],
        shh_opts_sets: &'a [Vec<&'static str>],
    ) -> impl Iterator<Item = Vec<String>> + use<'a> {
        let profiles: Vec<_> = cmds
            .iter()
            .enumerate()
            .map(|(i, cmd)| {
                let profile = profile_dir.join(format!("profile{i}"));
                // Socket addresses are decoded with network firewalling, as when profiling a service
                shh_cmd("run")
                    .args(["-f", "-p"])
                    .arg(&profile)
                    .arg("--")
                    .args(*cmd)
                    .unwrap();
                profile
            })
            .collect();
        let all_sd_opts: Vec<_> = shh_opts_sets
            .iter()
            .map(|shh_opts| {
                // Preserve the original profiles for subsequent option sets
                let profile_copies = profiles.iter().enumerate().map(|(i, profile)| {
                    let copy = profile.with_extension("merged");
                    fs::copy(profile, &copy).unwrap();
                    let mut arg = OsString::from(if unsandboxed.contains(&i) { "+" } else { "" });
                    arg.push(copy);
                    arg
                });
                let output = shh_cmd("merge-profile-data")
                    .args(shh_opts)
                    .arg("--")
                    .args(profile_copies)
                    .unwrap();
                let opts = suggested_options(&output.stdout);
                output.assert().success();
                opts
            })
            .collect();
        iter::zip(shh_opts_sets, all_sd_opts).map(|(shh_opts, sd_opts)| {
            eprintln!("shh run option: {}", shh_opts.join(" "));
            sd_opts
        })
    }

    /// Create a temporary directory any user can write, on a file system honoring set-id bits and file capabilities
    fn shared_tempdir() -> tempfile::TempDir {
        let dir = tempfile::tempdir_in("/mnt/tmp").unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o777)).unwrap();
        dir
    }

    /// Run systemd-run for given command, with options
    fn systemd_run(cmd: &[&str], sd_opts: &[String], user: bool) -> Assert {
        let mut sd_cmd = if user {
            user_manager_command("systemd-run")
        } else {
            Command::new("systemd-run")
        };
        sd_cmd.args(["-P", "-G", "--wait"]);
        for sd_opt in sd_opts {
            // Some options are supported in systemd unit files but not by systemd-run, work around that
            let sd_opt = match sd_opt.as_str() {
                // https://github.com/systemd/systemd/issues/36222#issuecomment-2623967515
                "PrivateTmp=disconnected" => "PrivateTmpEx=disconnected".to_owned(),
                "RestrictAddressFamilies=none" => "RestrictAddressFamilies=".to_owned(),
                // systemd-run expands no specifier
                s => s.replace("%%", "%"),
            };
            sd_cmd.args(["-p", &sd_opt]);
        }
        // Post commands start once the main command's mounts are set up
        sd_cmd
            .args(["-p", "Type=exec", "-p", "Environment=LANG=C", "--"])
            .args(cmd);
        eprintln!(
            "{}",
            shlex::try_join(
                iter::once(sd_cmd.get_program())
                    .chain(sd_cmd.get_args())
                    .map(|arg| arg.to_str().unwrap())
            )
            .unwrap()
        );
        let assrt = sd_cmd.unwrap().assert();
        // eprintln!("{}", String::from_utf8_lossy(&assrt.get_output().stdout));
        // eprintln!("{}", String::from_utf8_lossy(&assrt.get_output().stderr));
        assrt.success()
    }

    /// Generate all combinations of `shh run` args to test
    fn all_shh_run_opts() -> Vec<Vec<&'static str>> {
        let args_mode = vec![vec!["-m", "generic"], vec![], vec!["-m", "aggressive"]];
        let args_fs = vec![
            vec![],
            vec!["-w"],
            vec!["-w", "--merge-paths-threshold", "1"],
            vec!["-w", "--merge-paths-threshold", "2"],
            vec!["-w", "--merge-paths-threshold", "10"],
            vec!["-w", "--merge-paths-threshold", "100"],
        ];
        let args_fw = vec![vec![], vec!["-f"]];
        let mut combinations = Vec::with_capacity(args_mode.len() * args_fs.len() * args_fw.len());
        for arg_mode in &args_mode {
            for arg_fs in &args_fs {
                for arg_fw in &args_fw {
                    if arg_mode.get(1).is_some_and(|m| *m == "generic")
                        && (!arg_fs.is_empty() || !arg_fw.is_empty())
                    {
                        // Generic mode is incompatible with those
                        continue;
                    }
                    let mut args = Vec::with_capacity(arg_mode.len() + arg_fs.len() + arg_fw.len());
                    args.extend(arg_mode);
                    args.extend(arg_fs);
                    args.extend(arg_fw);
                    combinations.push(args);
                }
            }
        }
        combinations
    }

    /// Build every `shh run` option set for a system or user service
    fn shh_run_opts(user: bool) -> Vec<Vec<&'static str>> {
        ALL_SHH_RUN_OPTS
            .iter()
            .map(|shh_opts| {
                let mut shh_opts = shh_opts.clone();
                if user {
                    shh_opts.extend(["-i", "user"]);
                }
                shh_opts
            })
            .collect()
    }

    /// Build every `shh run` option set, and one enabling the `NoExecPaths` option alone
    fn shh_run_opts_no_exec_paths() -> Vec<Vec<&'static str>> {
        let mut shh_opts_sets = ALL_SHH_RUN_OPTS.clone();
        // Without path merging, nor the bind mounts of InaccessiblePaths, which systemd leaves out of NoExecPaths=
        shh_opts_sets.push(vec![
            "-w",
            "--merge-paths-threshold",
            "100",
            "--systemd-options",
            "NoExecPaths",
        ]);
        shh_opts_sets
    }

    /// Profile a command, and run it with the options generated for every `shh run` option set as a system or
    /// user service
    fn profile_and_run(cmd: &[&str], user: bool) {
        profile_and_run_with_opts(cmd, &shh_run_opts(user), user);
    }

    /// Profile a command, and run it with the options generated for every `shh run` option set as a system and user
    /// service, checking its output holds each expected text
    fn profile_and_check_stdout(cmd: &[&str], expected: &[&str]) {
        for user in [false, true] {
            for sd_opts in generate_options(cmd, &shh_run_opts(user)) {
                let mut assert = systemd_run(cmd, &sd_opts, user);
                for text in expected {
                    assert = assert.stdout(predicate::str::contains(*text));
                }
            }
        }
    }

    /// Profile a command, and run it with the options generated for each given `shh run` option set as a system or
    /// user service
    fn profile_and_run_with_opts(cmd: &[&str], shh_opts_sets: &[Vec<&'static str>], user: bool) {
        for sd_opts in generate_options(cmd, shh_opts_sets) {
            let _ = systemd_run(cmd, &sd_opts, user);
        }
    }

    /// Profile a command, and run it as a system service with the options generated for every `shh run` option
    /// set, each checked to remove `caps` from the bounding set
    fn profile_and_run_dropping(cmd: &[&str], caps: &[&str]) {
        for sd_opts in generate_options(cmd, &ALL_SHH_RUN_OPTS) {
            let dropped: Vec<_> = sd_opts
                .iter()
                .filter_map(|opt| opt.strip_prefix("CapabilityBoundingSet=~"))
                .flat_map(|dropped| dropped.split(' '))
                .collect();
            assert!(caps.iter().all(|cap| dropped.contains(cap)));
            let _ = systemd_run(cmd, &sd_opts, false);
        }
    }

    /// Profile a command, and run it as a system or user service with the options generated for each `shh run`
    /// option set and, where the service can use it, for `ReadOnlyPaths` alone, the latter checked to make `path`
    /// writable
    fn profile_and_run_with_writable_path(cmd: &[&str], path: &str, user: bool) {
        let mut shh_opts_sets = shh_run_opts(user);
        let mut read_only_paths = vec!["-w", "--systemd-options", "ReadOnlyPaths"];
        if user {
            read_only_paths.extend(["-i", "user"]);
        }
        if !user || !apparmor_restricts_user_namespaces() {
            shh_opts_sets.push(read_only_paths);
        }
        let writable = format!("ReadWritePaths=-{path}");
        for (shh_opts, sd_opts) in iter::zip(&shh_opts_sets, generate_options(cmd, &shh_opts_sets))
        {
            if shh_opts.contains(&"ReadOnlyPaths") {
                assert!(sd_opts.contains(&writable));
            }
            let _ = systemd_run(cmd, &sd_opts, user);
        }
    }

    /// Profile a command, and run it as a system service with the options generated for every `shh run` option
    /// set, each checked to include one starting with `prefix`
    fn profile_and_run_requiring(cmd: &[&str], prefix: &str) {
        for sd_opts in generate_options(cmd, &ALL_SHH_RUN_OPTS) {
            assert!(sd_opts.iter().any(|o| o.starts_with(prefix)));
            let _ = systemd_run(cmd, &sd_opts, false);
        }
    }

    /// Profile a command in a system service of the test user with unit properties, and run it in one with the
    /// options generated for every `shh run` option set
    fn profile_and_run_as_test_user(cmd: &[&str], properties: &[&str]) {
        let dir = shared_tempdir();
        for sd_opts in generate_test_user_options(dir.path(), cmd, properties, &[], &[]) {
            systemd_run(cmd, &sd_opts, false);
        }
    }

    /// Build a command acting on the test user's manager
    fn user_manager_command(program: &str) -> Command {
        let mut cmd = Command::new(program);
        let machine = format!("{}@.host", env::var("TEST_USER").unwrap());
        cmd.args(["--user", "-M", &machine]);
        cmd
    }

    /// Start `sleep` in a unit of the test user's manager with `systemd-run` arguments, wait for its exec, and return
    /// its PID
    fn start_user_sleep(unit: &str, args: &[&str]) -> String {
        user_manager_command("systemd-run")
            .args(["--unit", unit, "--service-type=exec"])
            .args(args)
            .args(["sleep", "infinity"])
            .unwrap();
        let show = user_manager_command("systemctl")
            .args(["show", "-P", "MainPID", unit])
            .unwrap();
        str::from_utf8(&show.stdout).unwrap().trim_end().to_owned()
    }

    /// Profile a command with a `shh` binary and `shh run` arguments in a transient system unit with properties, wait for
    /// the log file it takes as last argument, and return the paths of the log and the profile, both in a directory
    fn start_profiled_unit(
        unit: &str,
        bin: &str,
        properties: &[&str],
        run_args: &[&str],
        cmd: &[&str],
        dir: &Path,
    ) -> (PathBuf, PathBuf) {
        let [log, profile] = ["log", "profile"].map(|name| dir.join(name));
        Command::new("systemd-run")
            .args(["-G", "-q", "--unit", unit])
            .args(properties.iter().flat_map(|p| ["-p", p]))
            .arg("--")
            .arg(bin)
            .arg("run")
            .args(run_args)
            .arg("-p")
            .arg(&profile)
            .arg("--")
            .args(cmd)
            .arg(&log)
            .unwrap();
        wait_until(|| fs::exists(&log).unwrap());
        (log, profile)
    }

    /// Wait for a condition to hold, failing after a minute
    #[track_caller]
    fn wait_until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !condition() {
            assert!(Instant::now() < deadline);
            thread::sleep(WRITE_INTERVAL);
        }
    }

    /// Merge a profile, and check options are generated from it
    fn assert_profile_generates_options(profile: &Path) {
        let output = Command::new(shh_bin())
            .args(["merge-profile-data", "--"])
            .arg(profile)
            .unwrap();
        assert!(!suggested_options(&output.stdout).is_empty());
    }

    /// Stop a unit, and check the content of its log and that its profile is usable
    fn check_stop(unit: &str, log: &Path, profile: &Path, expected_log: &str) {
        Command::new("systemctl").args(["stop", unit]).unwrap();
        assert_eq!(fs::read_to_string(log).unwrap(), expected_log);
        assert_profile_generates_options(profile);
    }

    /// Reload then stop a unit profiling `LOG_SIGNALS_SCRIPT`, and check each signal is logged once and its profile is
    /// usable
    fn check_reload_and_stop(unit: &str, log: &Path, profile: &Path) {
        Command::new("systemctl").args(["reload", unit]).unwrap();
        // The signal may be logged after the reload command has exited
        wait_until(|| fs::read_to_string(log).unwrap().contains("SIGHUP"));
        check_stop(unit, log, profile, "ready\nSIGHUP\nSIGTERM\ndone\n");
    }

    /// Profile a command outliving the stop timeout of its unit, stop the unit, and check its merged profile holds the
    /// path of the log file, the last argument of the command
    fn check_stop_timeout(
        unit: &str,
        properties: &[&str],
        run_args: &[&str],
        cmd: &[&str],
        dir: &Path,
    ) {
        let [merged, profile] =
            ["merged", "profile"].map(|name| dir.join(name).to_str().unwrap().to_owned());
        let bin = shh_bin();
        let merge = format!("ExecStopPost={bin} merge-profile-data -o {merged} {profile}");
        let (log, _) = start_profiled_unit(
            unit,
            &bin,
            &[&["TimeoutStopSec=2", &merge], properties].concat(),
            run_args,
            cmd,
            dir,
        );
        Command::new("systemctl").args(["stop", unit]).unwrap();
        let merged = fs::read(&merged).unwrap();
        assert!(String::from_utf8_lossy(&merged).contains(log.to_str().unwrap()));
    }

    /// Profile a forking unit with a `shh` binary, properties and `shh run` arguments, and check its daemon, whose PID is
    /// written to `pid` in a directory, is its main process, holds no inheritable or ambient capability, gets its reload
    /// and stop signals once, and has a profile
    fn check_forking_main_process(
        unit: &str,
        bin: &str,
        dir: &Path,
        properties: &[&str],
        run_args: &[&str],
    ) {
        let pid_file = dir.join("pid");
        // The daemon stays in the process group of the command, which `shh run` signals for some senders
        let script = format!(
            r#"python3 -c "$0" "$1" </dev/null >/dev/null 2>&1 & echo $! > {}"#,
            pid_file.to_str().unwrap()
        );
        let (log, profile) = start_profiled_unit(
            unit,
            bin,
            &[
                &["Type=forking", "ExecReload=/bin/kill -HUP $MAINPID"],
                properties,
            ]
            .concat(),
            run_args,
            &["sh", "-c", &script, LOG_SIGNALS_SCRIPT],
            dir,
        );
        let show = Command::new("systemctl")
            .args(["show", "-P", "MainPID", unit])
            .unwrap();
        assert_eq!(show.stdout, fs::read(&pid_file).unwrap());
        let pid = str::from_utf8(&show.stdout).unwrap().trim_end();
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        assert!(status.contains("CapInh:\t0000000000000000\n"));
        assert!(status.contains("CapAmb:\t0000000000000000\n"));
        check_reload_and_stop(unit, &log, &profile);
    }

    /// PID of the oldest process of the test user, kept running by lingering in the test environment
    fn oldest_test_user_pid() -> String {
        let pgrep = Command::new("pgrep")
            .args(["-o", "-u", &env::var("TEST_USER").unwrap()])
            .unwrap();
        str::from_utf8(&pgrep.stdout).unwrap().trim_end().to_owned()
    }

    /// Run a function in a thread every `WRITE_INTERVAL`, until the returned sender is dropped
    fn run_periodically(f: impl Fn() + Send + 'static) -> mpsc::Sender<()> {
        let (stop, stopped) = mpsc::channel();
        thread::spawn(move || {
            while stopped.recv_timeout(WRITE_INTERVAL) == Err(mpsc::RecvTimeoutError::Timeout) {
                f();
            }
        });
        stop
    }

    /// Send UDP datagrams from 127.0.0.2 to a free port of 127.0.0.1 every `WRITE_INTERVAL`, until the returned
    /// sender is dropped
    fn send_udp_to_free_port() -> (u16, mpsc::Sender<()>) {
        let port = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let socket = UdpSocket::bind("127.0.0.2:0").unwrap();
        let stop = run_periodically(move || {
            socket.send_to(b"x", ("127.0.0.1", port)).unwrap();
        });
        (port, stop)
    }

    /// Connect over TCP from 127.0.0.2 to a free port of 127.0.0.1 every `WRITE_INTERVAL`, closing each connection
    /// without a reset, until the returned sender is dropped
    fn connect_tcp_to_free_port() -> (u16, mpsc::Sender<()>) {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let src = socket::SockaddrIn::new(127, 0, 0, 2, 0);
        let dst = socket::SockaddrIn::new(127, 0, 0, 1, port);
        let stop = run_periodically(move || {
            let sock = socket::socket(
                socket::AddressFamily::Inet,
                socket::SockType::Stream,
                socket::SockFlag::empty(),
                None,
            )
            .unwrap();
            socket::bind(sock.as_raw_fd(), &src).unwrap();
            // Refused while nothing listens
            let _ = socket::connect(sock.as_raw_fd(), &dst);
        });
        (port, stop)
    }

    /// Send 1024 UDP datagrams from 127.0.0.2 then one from 127.0.0.3 to a free port of 127.0.0.1, each time
    /// 127.0.0.4 receives a datagram on that port
    #[expect(clippy::infinite_loop)]
    fn send_udp_batches_to_free_port() -> u16 {
        let port = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let ready = UdpSocket::bind(("127.0.0.4", port)).unwrap();
        let [first, last] =
            ["127.0.0.2", "127.0.0.3"].map(|addr| UdpSocket::bind((addr, 0)).unwrap());
        thread::spawn(move || {
            loop {
                ready.recv(&mut [0]).unwrap();
                for i in 1..=1024 {
                    first.send_to(b"x", ("127.0.0.1", port)).unwrap();
                    // Keeps the receive queue below half its default size
                    while i % 10 == 0 && udp_rx_queue(port) > 100_000 {
                        thread::sleep(Duration::from_millis(1));
                    }
                }
                last.send_to(b"x", ("127.0.0.1", port)).unwrap();
            }
        });
        port
    }

    /// Size of the receive queue of the UDP socket bound to a port of 127.0.0.1, in bytes
    fn udp_rx_queue(port: u16) -> usize {
        let local_address = format!("0100007F:{port:04X}");
        let sockets = fs::read_to_string("/proc/net/udp").unwrap();
        let socket = sockets
            .lines()
            .find(|line| line.split_whitespace().nth(1) == Some(local_address.as_str()))
            .unwrap();
        let (_, rx_queue) = socket
            .split_whitespace()
            .nth(4)
            .unwrap()
            .split_once(':')
            .unwrap();
        usize::from_str_radix(rx_queue, 16).unwrap()
    }

    /// Compile a C program from its source
    fn compile_c(src: &str, gcc_args: &[&str], output: &Path) {
        Command::new("gcc")
            .args(gcc_args)
            .args(["-x", "c", "-o"])
            .arg(output)
            .arg("-")
            .write_stdin(src)
            .unwrap();
    }

    /// Compile a static program exiting successfully
    fn compile_static_true(output: &Path) {
        compile_c("int main(void) { return 0; }", &["-static"], output);
    }

    /// Create an entry of a type: `file`, `dir`, `fifo`, or `symlink` to `/dev/null`
    fn create_entry(type_: &str, path: &Path) {
        match type_ {
            "file" => fs::write(path, "").unwrap(),
            "dir" => fs::create_dir(path).unwrap(),
            "fifo" => unistd::mkfifo(path, stat::Mode::from_bits(0o666).unwrap()).unwrap(),
            "symlink" => unix::fs::symlink("/dev/null", path).unwrap(),
            _ => unreachable!(),
        }
    }

    /// Remove an entry, a directory or not
    fn remove_entry(path: &Path) {
        if fs::symlink_metadata(path).unwrap().is_dir() {
            fs::remove_dir_all(path).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
    }

    /// Profile a command, and run it as a system service with the options generated for each `shh` option set,
    /// cleaning up after each step
    fn profile_and_run_with_cleanup(
        cmd: &[&str],
        shh_opts_sets: &[Vec<&'static str>],
        cleanup: impl Fn(),
    ) {
        let all_sd_opts = generate_options(cmd, shh_opts_sets);
        cleanup();
        for sd_opts in all_sd_opts {
            let _ = systemd_run(cmd, &sd_opts, false);
            cleanup();
        }
    }

    /// Profile a command creating paths, and run it as a system service with the options generated for every
    /// `shh run` option set, removing the paths after each step
    fn profile_and_run_creating_paths<P>(cmd: &[&str], paths: &[P])
    where
        P: AsRef<Path>,
    {
        profile_and_run_with_cleanup(cmd, &ALL_SHH_RUN_OPTS, || {
            for path in paths {
                remove_entry(path.as_ref());
            }
        });
    }

    /// Parse the major and minor numbers of a version, like `6.12.48+deb13-amd64`
    fn major_minor(version: &str) -> (u32, u32) {
        let mut numbers = version.split('.').map(|n| n.parse().unwrap());
        (numbers.next().unwrap(), numbers.next().unwrap())
    }

    /// Read the major and minor version of the running kernel
    fn kernel_version() -> (u32, u32) {
        major_minor(&fs::read_to_string("/proc/sys/kernel/osrelease").unwrap())
    }

    /// Read the major and minor version of strace
    fn strace_version() -> (u32, u32) {
        let output = Command::new("strace").arg("-V").unwrap();
        // Like `strace -- version 6.13`
        let first_line = output.stdout.lines().next().unwrap().unwrap();
        major_minor(first_line.rsplit(' ').next().unwrap())
    }

    /// Check whether `AppArmor` restricts unprivileged user namespaces
    fn apparmor_restricts_user_namespaces() -> bool {
        let knob = Path::new("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
        knob.exists() && fs::read_to_string(knob).unwrap() == "1\n"
    }

    #[test]
    fn list_systemd_options_matches_document() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_command_stub(
            dir.path(),
            "systemctl",
            "#!/bin/sh\necho 'systemd 263 (263)'\n",
        );
        Command::new(shh_bin())
            .env("PATH", path)
            .arg("list-systemd-options")
            .assert()
            .success()
            .stdout(concat!(include_str!("../systemd_options.md"), "\n"));
    }

    #[test]
    fn run_matches_merge_profile_data() {
        // Generate options with `shh run` directly, as when merging profile data, for option sets covering every
        // option kind, from a working directory the options depend on
        let cmd = ["true"];
        let shh_opts_sets = [
            vec!["-m", "generic"],
            vec!["-m", "aggressive", "-w", "-f"],
            vec!["-m", "aggressive", "-w", "-f", "-i", "user"],
        ];
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        for (shh_opts, merged_sd_opts) in iter::zip(
            &shh_opts_sets,
            generate_service_options(dir.path(), &[&cmd], &[], &shh_opts_sets),
        ) {
            let output = Command::new(shh_bin())
                .current_dir(&dir)
                .arg("run")
                .args(shh_opts)
                .arg("--")
                .args(cmd)
                .unwrap();
            assert_eq!(suggested_options(&output.stdout), merged_sd_opts);
        }
    }

    #[test]
    fn run_argv0() {
        let dir = tempfile::tempdir().unwrap();
        Command::new(shh_bin())
            .args(["run", "--argv0", "-p"])
            .arg(dir.path().join("profile"))
            .args(["--", "cat", "--help", "/proc/self/cmdline"])
            .assert()
            .success()
            .stdout(b"--help\0/proc/self/cmdline\0".to_vec());
    }

    #[test]
    fn run_argv0_missing() {
        Command::new(shh_bin())
            .args(["run", "--argv0", "--", "true"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "Missing argv[0] after the program",
            ));
    }

    #[test]
    fn run_stdin() {
        // The profiled command reads the standard input of `shh run`
        let dir = tempfile::tempdir().unwrap();
        Command::new(shh_bin())
            .args(["run", "-p"])
            .arg(dir.path().join("profile"))
            .args(["--", "cat"])
            .write_stdin("x")
            .assert()
            .success()
            .stdout("x");
    }

    #[test]
    fn run_signal_exited_command() {
        // A signal received once the profiled command has exited, a process it started running until the standard input
        // is closed
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let mut shh = process::Command::new(shh_bin())
            .args(["run", "-p"])
            .arg(dir.path().join("profile"))
            .args(["--", "sh", "-c", "exec 3<&0; cat <&3 & echo $$"])
            .stdin(process::Stdio::piped())
            .stdout(process::Stdio::piped())
            .stderr(fs::File::create(&log).unwrap())
            .env("RUST_LOG", "warn")
            .spawn()
            .unwrap();
        let stdout = BufReader::new(shh.stdout.as_mut().unwrap());
        let pid = stdout.lines().next().unwrap().unwrap();
        let status_path = format!("/proc/{pid}/status");
        // shh sees the command as exited only once strace has released it
        let exited = || {
            let status = fs::read_to_string(&status_path).unwrap();
            status.contains("State:\tZ") && status.contains("TracerPid:\t0\n")
        };
        wait_until(exited);
        Command::new("kill")
            .args(["-ALRM", &shh.id().to_string()])
            .unwrap();
        wait_until(|| {
            fs::read_to_string(&log)
                .unwrap()
                .contains("SIGALRM not relayed, the profiled command has exited")
        });
        assert!(exited());
        // Closes the standard input first
        assert!(shh.wait().unwrap().success());
    }

    #[test]
    fn run_forking_exit_status() {
        // `shh run` exits with the status of a command leaving a process running until the standard input is closed,
        // and profiles that process until it exits
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        let mut shh = process::Command::new(shh_bin())
            .args(["run", "--forking", "-p"])
            .arg(&profile)
            .args(["--", "sh", "-c", "exec 3<&0; cat <&3 & exit 143"])
            .stdin(process::Stdio::piped())
            .stderr(process::Stdio::null())
            .spawn()
            .unwrap();
        let stdin = shh.stdin.take().unwrap();
        wait_until(|| shh.try_wait().unwrap().is_some());
        assert_eq!(shh.wait().unwrap().code(), Some(143));
        assert!(matches!(
            fs::File::open(&profile).unwrap().try_lock_shared(),
            Err(fs::TryLockError::WouldBlock)
        ));
        drop(stdin);
        assert_profile_generates_options(&profile);
    }

    #[test]
    fn run_exit_status() {
        let assert = Command::new(shh_bin())
            .args(["run", "--", "sh", "-c", "exit 143"])
            .assert()
            .code(143);
        assert!(!suggested_options(&assert.get_output().stdout).is_empty());
    }

    #[test]
    fn run_signal_exit() {
        // Signals `shh run` handles, ignores, catches, and whose action cannot be set
        for sig in [libc::SIGTERM, libc::SIGPIPE, libc::SIGSEGV, libc::SIGKILL] {
            for run_args in [&[][..], &["--forking"]] {
                let output = process::Command::new(shh_bin())
                    .arg("run")
                    .args(run_args)
                    .args(["--", "sh", "-c", &format!("ulimit -c 0; kill -{sig} $$")])
                    .stderr(process::Stdio::null())
                    .output()
                    .unwrap();
                assert_eq!(output.status.signal(), Some(sig));
                assert!(!output.status.core_dumped());
                assert!(!suggested_options(&output.stdout).is_empty());
            }
        }
    }

    #[test]
    fn run_forking_profile_error() {
        // `shh run` fails when the process continuing it exits before the profiled command starts
        Command::new(shh_bin())
            .args(["run", "--forking", "-p", "/missing/profile"])
            .args(["--", "true"])
            .timeout(Duration::from_secs(60))
            .assert()
            .code(1)
            .stderr(predicate::str::contains("Failed to read the status"));
    }

    #[test]
    fn run_strace_exit_before_output() {
        let dir = tempfile::tempdir().unwrap();
        Command::new(shh_bin())
            .env(
                "PATH",
                write_command_stub(dir.path(), "strace", FAILING_STRACE_SCRIPT),
            )
            .env("STARTED", dir.path().join("started"))
            .args(["run", "--", "true"])
            .timeout(Duration::from_secs(60))
            .assert()
            .code(1)
            .stderr(predicate::str::contains(
                "The profiled command never started",
            ));
    }

    #[test]
    fn run_strace_slow_attach() {
        let dir = tempfile::tempdir().unwrap();
        let assert = Command::new(shh_bin())
            .env(
                "PATH",
                write_command_stub(dir.path(), "strace", ALARMED_STRACE_SCRIPT),
            )
            .args(["run", "--", "sh", "-c"])
            .arg("echo started; kill -ALRM $$")
            .timeout(Duration::from_secs(60))
            .assert()
            .stdout(predicate::str::contains("started\n"));
        assert_eq!(assert.get_output().status.signal(), Some(libc::SIGALRM));
    }

    /// Check that a command started by a launcher ignores the same signals when profiled
    fn assert_profiled_ignored_signals(launcher: impl Fn() -> Command) {
        let dir = tempfile::tempdir().unwrap();
        let mut profiled = launcher();
        profiled
            .args([&shh_bin(), "run", "-p"])
            .arg(dir.path().join("profile"))
            .arg("--");
        let [direct, profiled] = [launcher(), profiled].map(|mut cmd| {
            cmd.args(["grep", "SigIgn", "/proc/self/status"])
                .timeout(Duration::from_secs(60))
                .assert()
                .success()
                .get_output()
                .stdout
                .clone()
        });
        assert_eq!(
            String::from_utf8(profiled).unwrap(),
            String::from_utf8(direct).unwrap()
        );
    }

    #[test]
    fn run_inherited_signal_actions() {
        for script in [
            r#"exec "$@""#,
            r#"trap '' PIPE; exec "$@""#,
            r#"trap '' ALRM; exec "$@""#,
            r#"trap '' PIPE ALRM; exec "$@""#,
        ] {
            assert_profiled_ignored_signals(|| {
                let mut cmd = Command::new("sh");
                cmd.args(["-c", script, "sh"]);
                cmd
            });
        }
    }

    #[test]
    fn systemd_run_ignore_sigpipe() {
        for properties in [&[][..], &["-p", "IgnoreSIGPIPE=no"]] {
            assert_profiled_ignored_signals(|| {
                let mut cmd = Command::new("systemd-run");
                cmd.args(["-P", "-G", "--wait", "-q"])
                    .args(properties)
                    .arg("--");
                cmd
            });
        }
    }

    #[test]
    fn systemd_run_waitid_denied() {
        // `shh run` cannot wait for the profiled command
        Command::new("systemd-run")
            .args(["-P", "-G", "--wait"])
            .args(["-p", "SystemCallFilter=~waitid:EPERM", "--"])
            .args([&shh_bin(), "run", "--", "true"])
            .timeout(Duration::from_secs(60))
            .assert()
            .code(1)
            .stderr(predicate::str::contains("Trace possibly cut short"));
    }

    #[test]
    fn run_pid_namespace() {
        // `/proc` shows the PIDs of the parent namespace
        // The init process of a PID namespace cannot die of a signal it sends itself
        for (script, code) in [("exit 0", 0), ("kill -TERM $$", 143)] {
            Command::new("unshare")
                .args(["--map-root-user", "--pid", "--fork", "--kill-child"])
                .args([&shh_bin(), "run", "--", "sh", "-c", script])
                .timeout(Duration::from_secs(60))
                .assert()
                .code(code);
        }
    }

    #[test]
    fn systemd_run_exit_status() {
        Command::new("systemd-run")
            .args(["-P", "-G", "--wait", "-q", "--"])
            .args([&shh_bin(), "run", "--", "sh", "-c", "exit 3"])
            .assert()
            .code(3);
    }

    #[test]
    fn run_error_before_strace() {
        // strace does not start when the working directory was removed, or when its log cannot be opened
        let dir = tempfile::tempdir().unwrap();
        let path = write_command_stub(dir.path(), "strace", FAILING_STRACE_SCRIPT);
        let started = dir.path().join("started");
        let working_dir = dir.path().join("cwd");
        fs::create_dir(&working_dir).unwrap();
        let mut no_working_dir = Command::new("sh");
        no_working_dir
            .args(["-c", r#"cd "$0" && rmdir "$0" && exec "$@""#])
            .arg(&working_dir)
            .arg(shh_bin())
            .args(["run", "--", "true"]);
        let mut no_log_dir = Command::new(shh_bin());
        no_log_dir
            .args(["run", "-l"])
            .arg(dir.path().join("missing/strace.log"))
            .args(["--", "true"]);
        for (mut cmd, error) in [
            (no_working_dir, "Failed to read current directory"),
            (no_log_dir, "Failed to open strace log"),
        ] {
            cmd.env("PATH", &path)
                .env("STARTED", &started)
                .timeout(Duration::from_secs(60))
                .assert()
                .code(1)
                .stderr(predicate::str::contains(error));
            assert!(!started.exists());
        }
    }

    #[test]
    fn run_killed_before_strace_output() {
        // strace exits without starting the command when `shh run` is killed before strace opens its output
        let dir = tempfile::tempdir().unwrap();
        let pid_path = dir.path().join("pid");
        let touched = dir.path().join("touched");
        let status = process::Command::new(shh_bin())
            .env(
                "PATH",
                write_command_stub(dir.path(), "strace", PARENT_KILLING_STRACE_SCRIPT),
            )
            .env("STRACE_PID", &pid_path)
            .args(["run", "--", "touch"])
            .arg(&touched)
            // A strace left behind would keep a captured output open
            .stdout(process::Stdio::null())
            .stderr(process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        let pid = fs::read_to_string(&pid_path).unwrap();
        let strace_proc = Path::new("/proc").join(pid.trim());
        let deadline = Instant::now() + Duration::from_secs(10);
        while strace_proc.exists() && Instant::now() < deadline {
            thread::sleep(WRITE_INTERVAL);
        }
        let left = strace_proc.exists();
        if left {
            Command::new("kill").args(["-KILL", pid.trim()]).unwrap();
        }
        assert!(!left);
        assert!(!touched.exists());
    }

    #[test]
    fn run_terminal_interrupt() {
        // Ctrl+C in a terminal, reaching a process the profiled command has started
        let dir = tempfile::tempdir().unwrap();
        let cmd = r#"exec "$SHH" run -p "$PROFILE" -- sh -c 'trap "trap - INT; kill -INT $$" INT; (trap "echo interrupted; exit" INT; echo ready; while true; do sleep 0.1; done); :'"#;
        let mut script = process::Command::new("timeout")
            // A shell cannot trap a signal ignored when it starts
            .args(["60", "env", "--default-signal=INT"])
            .args(["script", "-qec", cmd, "/dev/null"])
            .env("SHH", shh_bin())
            .env("PROFILE", dir.path().join("profile"))
            .env("RUST_LOG", "warn")
            .stdin(process::Stdio::piped())
            .stdout(process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(script.stdout.take().unwrap()).lines();
        assert!(stdout.any(|l| l.unwrap().contains("ready")));
        script.stdin.as_mut().unwrap().write_all(b"\x03").unwrap();
        assert!(stdout.any(|l| l.unwrap().contains("interrupted")));
        // The shell of the profiled command dies of the signal, which `script` exits with
        assert_eq!(script.wait().unwrap().code(), Some(130));
    }

    #[test]
    fn run_launcher_stop_signal() {
        // A stop signal from a parent process other than the service manager
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        Command::new("timeout")
            .args(["60", "sh", "-c"])
            .arg(r#""$@" & until [ -e "$0" ]; do sleep 0.1; done; kill $!; wait $!"#)
            .arg(&log)
            .arg(shh_bin())
            .args(["run", "-p"])
            .arg(dir.path().join("profile"))
            .args(["--", "sh", "-c"])
            .arg(r#"trap "" TERM; sleep 100 & trap - TERM; exec python3 -c "$0" "$1""#)
            .arg(LOG_SIGNALS_SCRIPT)
            .arg(&log)
            .unwrap();
        assert_eq!(fs::read_to_string(&log).unwrap(), "ready\nSIGTERM\ndone\n");
    }

    #[test]
    fn run_stop_signal_left_process() {
        // A stop signal from a process other than the parent, the profiled command leaving a process running
        let dir = tempfile::tempdir().unwrap();
        let mut timeout = process::Command::new("timeout")
            .arg("60")
            .arg(shh_bin())
            .args(["run", "-p"])
            .arg(dir.path().join("profile"))
            .args(["--", "sh", "-c"])
            .arg(r#"trap "" TERM; sleep 100 & trap - TERM; echo $PPID; wait"#)
            .stdout(process::Stdio::piped())
            .stderr(process::Stdio::null())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(timeout.stdout.take().unwrap());
        let shh_pid = stdout.lines().next().unwrap().unwrap();
        Command::new("kill").arg(shh_pid).unwrap();
        // `timeout` dies of the signal its command dies of
        assert_eq!(timeout.wait().unwrap().signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn run_terminal_stdin() {
        // A terminal is not passed to the profiled command
        let dir = tempfile::tempdir().unwrap();
        process::Command::new(shh_bin())
            .args(["run", "-p"])
            .arg(dir.path().join("profile"))
            .args(["--", "readlink", "/proc/self/fd/0"])
            .stdin(fs::File::open("/dev/ptmx").unwrap())
            .assert()
            .success()
            .stdout("/dev/null\n");
    }

    #[test]
    fn run_locale() {
        // The profiled command gets the locale variables of `shh run`, and strace a fixed locale
        const SCRIPT: &str = r#"
            echo "$LANG ${LC_ALL-unset}"
            strace_pid=$(sed -n 's/^TracerPid:\t//p' "/proc/$$/status")
            grep -z '^LC_ALL=' "/proc/$strace_pid/environ" | tr '\0' '\n'
        "#;
        let dir = tempfile::tempdir().unwrap();
        for (lc_all, expected) in [
            (Some("fr_FR.ISO-8859-1"), "fr_FR.ISO-8859-1"),
            (None, "unset"),
        ] {
            Command::new(shh_bin())
                .args(["run", "-p"])
                .arg(dir.path().join("profile"))
                .args(["--", "sh", "-c", SCRIPT])
                .env("LANG", "fr_FR.UTF-8")
                .env_remove("LC_ALL")
                .envs(lc_all.map(|value| ("LC_ALL", value)))
                .assert()
                .success()
                .stdout(format!("fr_FR.UTF-8 {expected}\nLC_ALL=C\n"));
        }
    }

    #[test]
    fn merge_profile_data_command_never_started() {
        // Commands that never start do not affect the merged options
        let dir = tempfile::tempdir().unwrap();
        let [started, started_copy, missing] =
            ["started", "started_copy", "missing"].map(|name| dir.path().join(name));
        Command::new(shh_bin())
            .args(["run", "-p"])
            .arg(&started)
            .args(["--", "true"])
            .assert()
            .success();
        Command::new(shh_bin())
            .args(["run", "-p"])
            .arg(&missing)
            .args(["--", "/nonexistent"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "The profiled command never started",
            ));
        fs::copy(&started, &started_copy).unwrap();
        let merged_options = |paths: &[&Path]| {
            let output = Command::new(shh_bin())
                .args(["merge-profile-data", "--"])
                .args(paths)
                .unwrap();
            suggested_options(&output.stdout)
        };
        assert_eq!(
            merged_options(&[&started, &missing, Path::new("?/nonexistent")]),
            merged_options(&[&started_copy])
        );
    }

    #[test]
    fn merge_profile_data_missing_start_profile() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        Command::new(shh_bin())
            .args(["run", "-p"])
            .arg(&profile)
            .args(["--", "true"])
            .assert()
            .success();
        let merge = |arg: &OsStr| {
            Command::new(shh_bin())
                .args(["merge-profile-data", "--"])
                .arg(dir.path().join("start"))
                .arg(arg)
                .assert()
        };
        merge(profile.as_os_str())
            .failure()
            .stdout("")
            .stderr(predicate::str::contains("Missing profile data file"));
        // An instance started before its unit was profiled only leaves the profile of its stop command
        let mut optional_arg = OsString::from("?");
        optional_arg.push(&profile);
        merge(&optional_arg).success().stdout("");
        // An inaccessible profile is not a missing one
        unix::fs::symlink("start", dir.path().join("start")).unwrap();
        merge(&optional_arg)
            .failure()
            .stdout("")
            .stderr(predicate::str::contains("Failed to access"));
        // A service may have no start command
        assert!(fs::exists(&profile).unwrap());
        let output = Command::new(shh_bin())
            .current_dir(&dir)
            .args(["merge-profile-data", "--", "?reload", "?profile"])
            .unwrap();
        assert!(!suggested_options(&output.stdout).is_empty());
        assert!(!fs::exists(&profile).unwrap());
    }

    #[test]
    fn merge_profile_data_unterminated() {
        // A profile cut short without a stop timeout
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        fs::write(&profile, "").unwrap();
        for service_result in [None, Some("success")] {
            Command::new(shh_bin())
                .args(["merge-profile-data", "--"])
                .arg(&profile)
                .envs(service_result.map(|r| ("SERVICE_RESULT", r)))
                .assert()
                .failure()
                .stderr(predicate::str::contains("Unterminated profile data file"));
        }
    }

    #[test]
    fn merge_profile_data_output_file() {
        let dir = tempfile::tempdir().unwrap();
        let shh = |args: &[&str]| {
            let mut cmd = Command::new(shh_bin());
            cmd.current_dir(&dir).args(args);
            cmd
        };
        shh(&["run", "-p", "profile", "--", "true"])
            .assert()
            .success();
        // A failed write keeps the profile
        shh(&["merge-profile-data", "-o", ".", "--", "profile"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("Failed to write"));
        shh(&["merge-profile-data", "-o", "merged", "--", "profile"])
            .assert()
            .success()
            .stdout("");
        assert!(fs::exists(dir.path().join("merged")).unwrap());
        assert!(!fs::exists(dir.path().join("profile")).unwrap());
    }

    #[test]
    fn merge_profile_data_unsandboxed_command_not_run() {
        // The user manager fails to start an unsandboxed command of a unit with a `TemporaryFileSystem=`, even one that
        // has not run while profiled
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        for (args, empty_mounts) in [(&[][..], true), (&["+?/nonexistent"], false)] {
            Command::new(shh_bin())
                .args(["run", "-p"])
                .arg(&profile)
                .args(["--", "cat", "/etc/hostname"])
                .assert()
                .success();
            let output = Command::new(shh_bin())
                .args(["merge-profile-data", "-i", "user", "-w", "--"])
                .arg(&profile)
                .args(args)
                .unwrap();
            assert_eq!(
                suggested_options(&output.stdout)
                    .iter()
                    .any(|o| o.starts_with("TemporaryFileSystem=")),
                empty_mounts && !apparmor_restricts_user_namespaces()
            );
        }
    }

    #[test]
    fn profile_user_service() {
        let name = "shh-user-service-test";
        let unit_path = format!("/etc/systemd/user/{name}.service");
        let systemctl = |args: &[&str]| {
            user_manager_command("systemctl").args(args).unwrap();
        };
        let shh_service = |args: &[&str]| {
            user_manager_command("systemd-run")
                .args(["-P", "-G", "--wait", "--", &shh_bin(), "service"])
                .args(args)
                .args([name, "-i", "user"])
                .unwrap()
        };
        let dir = shared_tempdir();
        let set_id_true = dir.path().join("true");
        fs::copy("/bin/true", &set_id_true).unwrap();
        fs::set_permissions(&set_id_true, Permissions::from_mode(0o4755)).unwrap();
        // No option is compatible with a set-user-ID program
        for (cmd, has_options) in [(set_id_true.to_str().unwrap(), false), ("/bin/true", true)] {
            fs::write(
                &unit_path,
                format!("[Service]\nType=oneshot\nExecStart={cmd}\n"),
            )
            .unwrap();
            systemctl(&["daemon-reload"]);
            shh_service(&["start-profile", "--no-restart"]);
            systemctl(&["daemon-reload"]);
            // Returns once the command has exited
            systemctl(&["start", name]);
            shh_service(&["finish-profile", "-a", "--no-restart"])
                .assert()
                .stderr(
                    predicate::str::contains("Resolved systemd options:")
                        .count(usize::from(has_options)),
                )
                .stderr(
                    predicate::str::contains("No resolved systemd option")
                        .count(usize::from(!has_options)),
                );
            user_manager_command("systemctl")
                .args(["show", "-P", "DropInPaths", name])
                .assert()
                .success()
                .stdout(
                    predicate::str::contains("zz_shh-harden.conf").count(usize::from(has_options)),
                );
        }
        shh_service(&["reset"]);
        fs::remove_file(&unit_path).unwrap();
        systemctl(&["daemon-reload"]);
    }

    #[test]
    fn shh_systemd_min_version() {
        // Exercise the version check independently of the host's systemd version
        let bin_dir = tempfile::tempdir().unwrap();
        let path = write_command_stub(
            bin_dir.path(),
            "systemctl",
            "#!/bin/sh\necho 'systemd 251 (251.4-1)'\n",
        );
        Command::new(shh_bin())
            .env("PATH", &path)
            .args(["run", "--", "true"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "Systemd version >=252.0 is required",
            ));
        // Help does not depend on the host
        Command::new(shh_bin())
            .env("PATH", &path)
            .arg("--help")
            .assert()
            .success();
        write_command_stub(
            bin_dir.path(),
            "systemctl",
            "#!/bin/sh\necho 'systemd 252 (252)'\n",
        );
        Command::new(shh_bin())
            .env("PATH", &path)
            .args(["run", "--", "true"])
            .assert()
            .success();
    }

    #[test]
    fn systemd_run_true() {
        let cmd = ["true"];
        for user in [false, true] {
            profile_and_run(&cmd, user);
        }
    }

    #[test]
    fn systemd_run_system_instance_options_user_instance() {
        // Options only the system manager supports, requested alone for a unit of the test user's manager
        let shh_opts = [
            "-f",
            "-i",
            "user",
            "--systemd-options",
            "CapabilityBoundingSet",
            "SocketBindDeny",
            "IPAddressDeny",
        ];
        let output = Command::new(shh_bin())
            .env("RUST_LOG", "warn")
            .arg("run")
            .args(shh_opts)
            .args(["--", "true"])
            .unwrap();
        assert!(suggested_options(&output.stdout).is_empty());
        output
            .assert()
            .stderr(predicate::str::contains("No resolved systemd option"));
    }

    #[test]
    fn systemd_run_user_instance_user_namespace_knobs() {
        // The knobs are changed in child namespaces, as units of other tests need user namespaces
        let cmd = ["true"];
        let generate = |change_knobs: &str| {
            let output = Command::new("unshare")
                .args(["--user", "--map-root-user", "--mount", "sh", "-c"])
                .arg(format!(r#"{change_knobs} && exec "$@""#))
                .args(["sh", &shh_bin(), "run", "-i", "user", "--"])
                .args(cmd)
                .unwrap();
            suggested_options(&output.stdout)
        };

        // Both optional knobs missing, as on a vanilla kernel
        assert!(
            generate("mount -t tmpfs tmpfs /proc/sys/kernel")
                .contains(&"PrivateMounts=true".to_owned())
        );

        // Each knob denying user namespaces
        for change_knobs in [
            "echo 0 > /proc/sys/user/max_user_namespaces",
            "mount -t tmpfs tmpfs /proc/sys/kernel && echo 0 > /proc/sys/kernel/unprivileged_userns_clone",
            "mount -t tmpfs tmpfs /proc/sys/kernel && echo 1 > /proc/sys/kernel/apparmor_restrict_unprivileged_userns",
        ] {
            let sd_opts = generate(change_knobs);
            let names: Vec<_> = sd_opts
                .iter()
                .map(|opt| opt.split_once('=').unwrap().0)
                .collect();
            assert_eq!(
                names,
                [
                    "LockPersonality",
                    "RestrictRealtime",
                    "MemoryDenyWriteExecute",
                    "SystemCallArchitectures",
                    "RestrictAddressFamilies",
                    "SystemCallFilter",
                ]
            );
            systemd_run(&cmd, &sd_opts, true);
        }
    }

    #[test]
    fn systemd_run_private_users_user_instance_before_254() {
        // Generate options for a systemd version whose user manager sets up a user namespace only on request, then run
        // them with the installed one
        let bin_dir = tempfile::tempdir().unwrap();
        let path = write_command_stub(
            bin_dir.path(),
            "systemctl",
            "#!/bin/sh\necho 'systemd 252 (252)'\n",
        );
        let cmd = ["true"];
        let output = Command::new(shh_bin())
            .env("PATH", &path)
            .args(["run", "-i", "user", "--"])
            .args(cmd)
            .unwrap();
        let sd_opts = suggested_options(&output.stdout);
        assert_eq!(
            sd_opts.contains(&"PrivateUsers=true".to_owned()),
            !apparmor_restricts_user_namespaces()
        );
        systemd_run(&cmd, &sd_opts, true);
    }

    #[test]
    fn systemd_run_write_dev_null() {
        let cmd = ["sh", "-c", ": > /dev/null"];
        for user in [false, true] {
            profile_and_run(&cmd, user);
        }
    }

    #[test]
    fn systemd_run_touch_dev_null() {
        let cmd = ["touch", "/dev/null"];
        for user in [false, true] {
            profile_and_run(&cmd, user);
        }
    }

    #[test]
    fn systemd_run_pty_allocation() {
        // A pty allocated through the multiplexer, then its slave opened by path
        let cmd = [
            "python3",
            "-c",
            "import os; m, s = os.openpty(); os.close(os.open(os.ttyname(s), os.O_RDWR | os.O_NOCTTY))",
        ];
        // The system manager creates the device nodes of its private /dev
        profile_and_run_requiring(&cmd, "PrivateDevices=true");
        profile_and_run(&cmd, true);
    }

    #[test]
    fn systemd_run_pty_slave_mode_change() {
        // Change the mode of the slave of an allocated pty, by path then through a descriptor
        let cmd = [
            "python3",
            "-c",
            "import os; m, s = os.openpty(); os.chmod(os.ttyname(s), 0o600); os.fchmod(s, 0o640)",
        ];
        for user in [false, true] {
            // Without the options that leave /dev writable under a read-only root
            // The exception covers the directory of the slave, which exists when the unit starts
            profile_and_run_with_writable_path(&cmd, "/dev/pts", user);
        }
    }

    #[test]
    fn systemd_run_proc_self_write() {
        // Write back the OOM score adjustment of the process from a thread other than its leader, with and without a
        // creation flag
        for flags in ["os.O_WRONLY", "os.O_WRONLY | os.O_CREAT"] {
            let script = format!(
                "import concurrent.futures, os; p = '/proc/self/oom_score_adj'; \
                 concurrent.futures.ThreadPoolExecutor().submit(\
                 lambda: os.write(os.open(p, {flags}), open(p, 'rb').read())).result()"
            );
            let cmd = ["python3", "-c", script.as_str()];
            for user in [false, true] {
                // Without the options that leave /proc writable under a read-only root
                // The exception covers the procfs, whose process entries differ in every run
                profile_and_run_with_writable_path(&cmd, "/proc", user);
            }
        }
    }

    #[test]
    fn systemd_run_proc_fd_write_chroot() {
        // Write back the OOM score adjustment of the process through a procfs descriptor opened before a chroot
        let cmd = [
            "python3",
            "-c",
            "import os; p = f'{os.getpid()}/oom_score_adj'; fd = os.open('/proc', os.O_DIRECTORY); os.chroot('/usr'); \
             v = os.read(os.open(p, os.O_RDONLY, dir_fd=fd), 16); os.write(os.open(p, os.O_WRONLY, dir_fd=fd), v)",
        ];
        // Only root can chroot
        profile_and_run_with_writable_path(&cmd, "/proc", false);
    }

    #[test]
    fn systemd_run_iface_entry_write() {
        // Create a dummy interface, write back one of its entries, and remove the interface whatever the write status
        let script = "ip link add shh104 type dummy || exit; \
                      python3 -c 'import os, sys; p = sys.argv[1]; v = open(p, \"rb\").read(); \
                      os.write(os.open(p, os.O_WRONLY), v)' \"$1\"; \
                      status=$?; ip link del shh104 && exit $status";
        let check = |prefix: &[&str], entry: &str, dir: &str| {
            let cmd = [prefix, &["sh", "-c", script, "sh", entry]].concat();
            // Only root can create an interface outside a user namespace
            profile_and_run_with_writable_path(&cmd, dir, false);
        };
        let sysctl = "/proc/sys/net/ipv4/conf/shh104/forwarding";
        check(&[], sysctl, "/proc/sys/net");
        check(&["unshare", "-n"], sysctl, "/proc/sys/net");
        check(&[], "/sys/class/net/shh104/mtu", "/sys/devices/virtual/net");
    }

    #[test]
    fn systemd_run_network_namespace_entry_read() {
        // Read entries of an interface created outside the profiled command, and a sysctl of the initial network
        // namespace only
        Command::new("ip")
            .args(["link", "add", "shh99", "type", "dummy"])
            .unwrap();
        for user in [false, true] {
            for entry in [
                "/sys/class/net/shh99/address",
                "/proc/sys/net/ipv4/conf/shh99/forwarding",
                "/proc/net/dev_snmp6/shh99",
                "/proc/sys/net/core/netdev_max_backlog",
            ] {
                profile_and_run(&["cat", entry], user);
            }
        }
        Command::new("ip").args(["link", "del", "shh99"]).unwrap();
    }

    #[test]
    fn systemd_run_device_iface_entry_write() {
        // Rename the interface of a simulated radio device, write back its MTU, and restore its name whatever the write
        // status
        if !Command::new("modprobe")
            .arg("mac80211_hwsim")
            .output()
            .unwrap()
            .status
            .success()
        {
            eprintln!("Kernel without mac80211_hwsim, skipping");
            return;
        }
        // Let udev name the interfaces of the radios
        Command::new("udevadm").arg("settle").unwrap();
        let net = "/sys/devices/virtual/mac80211_hwsim/hwsim0/net";
        let [name]: [_; 1] = fs::read_dir(net)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let script = "ip link set \"$1\" down && ip link set \"$1\" name shh104dev || exit; \
                      python3 -c 'import os; p = \"/sys/class/net/shh104dev/mtu\"; v = open(p, \"rb\").read(); \
                      os.write(os.open(p, os.O_WRONLY), v)'; \
                      status=$?; ip link set shh104dev name \"$1\" && exit $status";
        let cmd = ["sh", "-c", script, "sh", name.to_str().unwrap()];
        // Only root can rename an interface outside a user namespace
        profile_and_run_with_writable_path(&cmd, net, false);
    }

    #[test]
    fn systemd_run_write_dev_kmsg() {
        // Only root can open /dev/kmsg for writing, which unlike reading needs no CAP_SYSLOG
        let cmd = [
            "python3",
            "-c",
            "import os; os.close(os.open('/dev/kmsg', os.O_WRONLY))",
        ];
        profile_and_run_dropping(&cmd, &["CAP_SYSLOG"]);
    }

    #[test]
    fn systemd_run_write_fifo_read_only() {
        // Open an existing FIFO for writing on a read-only mount, which a FIFO ignores, with a creation flag that
        // only creates a regular file; a read-write open does not wait for the other end
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let fifo = dir.path().join("fifo");
        create_entry("fifo", &fifo);
        let cmd = [
            "python3",
            "-c",
            "import os, sys; os.close(os.open(sys.argv[1], os.O_RDWR | os.O_CREAT))",
            fifo.to_str().unwrap(),
        ];
        profile_and_run_requiring(&cmd, "ProtectSystem=strict");
    }

    #[test]
    fn systemd_run_ls_dev() {
        // An entry only the host's /dev holds
        let marker = tempfile::Builder::new()
            .prefix("shh-")
            .tempdir_in("/dev")
            .unwrap();
        let name = marker.path().file_name().unwrap().to_str().unwrap();
        profile_and_check_stdout(&["ls", "/dev/"], &["log", name]);
    }

    #[test]
    fn systemd_run_ls_proc() {
        let cmd = ["ls", "/proc/1"];
        for user in [false, true] {
            profile_and_run(&cmd, user);
        }
    }

    #[test]
    fn systemd_run_read_kallsyms() {
        let cmd = ["head", "/proc/kallsyms"];
        for user in [false, true] {
            profile_and_run(&cmd, user);
        }
    }

    #[test]
    fn systemd_run_ls_modules() {
        let cmd = ["ls", "/usr/lib/modules/"];
        for user in [false, true] {
            profile_and_run(&cmd, user);
        }
    }

    #[test]
    fn systemd_run_dmesg() {
        let cmd = ["dmesg"];
        for sd_opts in generate_options(&cmd, &ALL_SHH_RUN_OPTS) {
            let assert = systemd_run(&cmd, &sd_opts, false);
            assert.stdout(predicate::str::is_match(KERNEL_LOG_REGEX).unwrap());
        }
    }

    #[test]
    fn systemd_run_systemctl() {
        let cmd = ["systemctl"];
        for user in [false, true] {
            let shh_opts_sets: Vec<_> = shh_run_opts(user)
                .into_iter()
                // This one breaks systemctl under load,
                // due to divergent code path that makes us deny `@io-event`
                .filter(|shh_opts| !shh_opts.contains(&"aggressive"))
                .collect();
            profile_and_run_with_opts(&cmd, &shh_opts_sets, user);
        }
    }

    #[test]
    fn systemd_run_ss() {
        let cmd = ["ss", "-l"];
        for user in [false, true] {
            profile_and_run(&cmd, user);
        }
    }

    #[test]
    fn systemd_run_mmap_wx() {
        let cmd = [
            "python3",
            "-c",
            "import mmap; mmap.mmap(-1, 4096, prot=mmap.PROT_WRITE|mmap.PROT_EXEC)",
        ];
        for user in [false, true] {
            profile_and_run(&cmd, user);
        }
    }

    #[test]
    fn systemd_run_sched_realtime() {
        let cmd = [
            "python3",
            "-c",
            "import os; os.sched_setscheduler(0, os.SCHED_RR, os.sched_param(os.sched_get_priority_min(os.SCHED_RR)))",
        ];
        profile_and_run(&cmd, false);
    }

    #[test]
    fn systemd_run_sched_reset_on_fork() {
        // RestrictRealtime= refuses the reset-on-fork flag even with a policy it allows
        let cmd = [
            "python3",
            "-c",
            "import os; os.sched_setscheduler(0, os.SCHED_OTHER | os.SCHED_RESET_ON_FORK, os.sched_param(0))",
        ];
        profile_and_run(&cmd, false);
    }

    #[test]
    fn systemd_run_failing_syscall() {
        // A call expected to fail with an error other than EPERM, like crun resetting its CPU affinity
        let cmd = [
            "python3",
            "-c",
            "import errno, os
try: os.sched_setaffinity(0, [])
except OSError as e: assert e.errno == errno.EINVAL, e
else: raise AssertionError",
        ];
        for user in [false, true] {
            profile_and_run(&cmd, user);
        }
    }

    #[test]
    fn systemd_run_bind() {
        let cmd = [
            "python3",
            "-c",
            "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.bind((\"127.0.0.1\", 1234))",
        ];
        for user in [false, true] {
            profile_and_run(&cmd, user);
        }
    }

    #[test]
    fn systemd_run_bind_port_0() {
        // Bind a port the kernel picks, which a SocketBindDeny= rule without port denies
        let cmd = [
            "python3",
            "-c",
            "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.bind((\"127.0.0.1\", 0))",
        ];
        profile_and_run(&cmd, false);
    }

    #[test]
    fn systemd_run_bind_unix() {
        // Bind a Unix socket, a write to its directory, and accept a connection from a client outside the service
        let mut shh_opts_sets = ALL_SHH_RUN_OPTS.clone();
        // Without the ReadWritePaths= that overrides an empty mount on the socket's directory
        shh_opts_sets.push(vec!["-w", "--systemd-options", "InaccessiblePaths"]);
        for dir in ["/var/lib", "/tmp"] {
            let path =
                Path::new(dir).join(format!("shh-test-{id}.sock", id = rand::random::<u16>()));
            let _ = fs::remove_file(&path);
            let client_path = path.clone();
            // Connect from outside the service until this directory's runs finish
            let _connecting = run_periodically(move || {
                // Absent or refused while nothing listens
                let _ = UnixStream::connect(&client_path);
            });
            let cmd = [
                "python3",
                "-c",
                "import socket, sys; s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(); s.settimeout(10); s.accept()",
                path.to_str().unwrap(),
            ];
            profile_and_run_with_cleanup(&cmd, &shh_opts_sets, || remove_entry(&path));
        }
    }

    #[test]
    fn systemd_run_uds_through_symlink() {
        // Connect to a Unix socket in /tmp through a symlink in /var/lib, a read of the symlink and of the
        // socket, then bind one in /tmp through a symlink in /var/lib to its directory, a write to that directory
        let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
        let link_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let sock = sock_dir.path().join("sock");
        let _listener = UnixListener::bind(&sock).unwrap();
        let sock_link = link_dir.path().join("sock");
        unix::fs::symlink(&sock, &sock_link).unwrap();
        let connect_cmd = [
            "python3",
            "-c",
            "import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])",
            sock_link.to_str().unwrap(),
        ];
        profile_and_run(&connect_cmd, false);
        let dir_link = link_dir.path().join("dir");
        unix::fs::symlink(sock_dir.path(), &dir_link).unwrap();
        let bound = dir_link.join("new");
        let bind_cmd = [
            "python3",
            "-c",
            "import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])",
            bound.to_str().unwrap(),
        ];
        profile_and_run_creating_paths(&bind_cmd, &[sock_dir.path().join("new")]);
    }

    #[test]
    fn systemd_run_sendmsg_udp() {
        // Send a UDP datagram to an address given only to sendmsg
        let cmd = [
            "python3",
            "-c",
            "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendmsg([b'x'], [], 0, ('127.0.0.1', 9))",
        ];
        profile_and_run(&cmd, false);
    }

    #[test]
    fn systemd_run_recvmsg_udp() {
        // Receive a UDP datagram from an address returned only by recvmsg
        let (port, _sending) = send_udp_to_free_port();
        let cmd = [
            "python3",
            "-c",
            "import socket, sys; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', int(sys.argv[1]))); s.settimeout(10); s.recvmsg(1)",
            &port.to_string(),
        ];
        profile_and_run(&cmd, false);
    }

    #[test]
    fn systemd_run_mmsg_udp() {
        // Send a UDP datagram to an address given only to sendmmsg, and receive one from an address returned only
        // by recvmmsg, which 32-bit x86 programs call as recvmmsg_time64
        let bin_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let bin = bin_dir.path().join("mmsg_udp");
        let bin_32bit = bin_dir.path().join("mmsg_udp_32bit");
        compile_c(MMSG_UDP_SRC, &[], &bin);
        compile_c(MMSG_UDP_SRC, &["-m32"], &bin_32bit);
        let (recv_port, _sending) = send_udp_to_free_port();
        let recv_port = recv_port.to_string();
        for (program, kind, port) in [
            (&bin, "sendmmsg", "9"),
            (&bin, "recvmmsg", &recv_port),
            (&bin_32bit, "recvmmsg", &recv_port),
        ] {
            let cmd = [program.to_str().unwrap(), kind, port, "1"];
            profile_and_run(&cmd, false);
        }
    }

    #[test]
    fn systemd_run_mmsg_udp_truncated() {
        // Pass sendmmsg and recvmmsg more messages than strace prints of an mmsghdr array, the last one received
        // from an address no printed message names
        let bin_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let bin = bin_dir.path().join("mmsg_udp");
        compile_c(MMSG_UDP_SRC, &[], &bin);
        let recv_port = send_udp_batches_to_free_port().to_string();
        for (kind, port) in [("sendmmsg", "9"), ("recvmmsg", recv_port.as_str())] {
            profile_and_run(&[bin.to_str().unwrap(), kind, port, "1025"], false);
        }
    }

    #[test]
    fn systemd_run_recv_unnamed_peer() {
        // Wait for incoming traffic from 127.0.0.2 through calls naming no peer, on a socket bound to 127.0.0.1, which
        // 32-bit x86 programs call as recvmmsg_time64 and sendfile64
        let bin_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let bin = bin_dir.path().join("recv_unnamed_peer");
        let bin_32bit = bin_dir.path().join("recv_unnamed_peer_32bit");
        compile_c(RECV_UNNAMED_PEER_SRC, &[], &bin);
        compile_c(
            RECV_UNNAMED_PEER_SRC,
            &["-m32", "-D_FILE_OFFSET_BITS=64"],
            &bin_32bit,
        );
        let opts = ALL_SHH_RUN_OPTS.as_slice();
        let (udp_port, _sending) = send_udp_to_free_port();
        let udp_port = udp_port.to_string();
        let (tcp_port, _connecting) = connect_tcp_to_free_port();
        let tcp_port = tcp_port.to_string();
        for (program, call, port) in [
            (&bin, "recvfrom", &udp_port),
            (&bin, "recvfrom-empty-addr", &udp_port),
            (&bin, "recvfrom-short-addr", &udp_port),
            (&bin, "recvmsg", &udp_port),
            (&bin, "recvmmsg", &udp_port),
            (&bin, "read", &udp_port),
            (&bin, "readv", &udp_port),
            (&bin, "preadv2", &udp_port),
            (&bin, "splice", &udp_port),
            (&bin, "sendfile", &udp_port),
            (&bin, "accept", &tcp_port),
            (&bin, "accept4", &tcp_port),
            (&bin_32bit, "recvmmsg", &udp_port),
            (&bin_32bit, "sendfile", &udp_port),
        ] {
            let cmd = [program.to_str().unwrap(), call, port];
            for (shh_opts, sd_opts) in iter::zip(opts, generate_options(&cmd, opts)) {
                // The peer of an accepted connection is named, not allowed with any other address
                if call.starts_with("accept") && shh_opts.contains(&"-f") {
                    assert!(sd_opts.contains(&"IPAddressAllow=127.0.0.1 127.0.0.2".to_owned()));
                }
                let _ = systemd_run(&cmd, &sd_opts, false);
            }
        }
    }

    #[test]
    fn systemd_run_dup_socket() {
        // Use a socket through a copy of its descriptor, made by each duplicating call or inherited by a forked child:
        // send to 127.0.0.5, bind a port, and disconnect the socket from its peer to receive from 127.0.0.2. 32-bit
        // x86 programs call fcntl as fcntl64
        let bin_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let bin = bin_dir.path().join("dup_socket");
        let bin_32bit = bin_dir.path().join("dup_socket_32bit");
        compile_c(DUP_SOCKET_SRC, &[], &bin);
        compile_c(DUP_SOCKET_SRC, &["-m32"], &bin_32bit);
        let (udp_port, _sending) = send_udp_to_free_port();
        let udp_port = udp_port.to_string();
        for (program, action, call, port) in [
            (&bin, "send", "dup", "9"),
            (&bin, "send", "dup2", "9"),
            (&bin, "send", "dup3", "9"),
            (&bin, "send", "F_DUPFD", "9"),
            (&bin, "send", "F_DUPFD_CLOEXEC", "9"),
            (&bin_32bit, "send", "F_DUPFD", "9"),
            (&bin_32bit, "send", "F_DUPFD_CLOEXEC", "9"),
            (&bin, "bind", "dup", "1235"),
            (&bin, "disconnect", "dup", &udp_port),
            (&bin, "disconnect", "fork", &udp_port),
        ] {
            let cmd = [program.to_str().unwrap(), action, call, port];
            profile_and_run(&cmd, false);
        }
    }

    #[test]
    fn systemd_run_passed_socket() {
        // Use sockets created by another process of the service, passed with SCM_RIGHTS before or after being bound,
        // or taken with pidfd_getfd: send datagrams to an address, and bind a port
        for case in ["unbound", "bound", "pidfd_getfd"] {
            profile_and_run(&["python3", "-c", PASSED_SOCKET_SCRIPT, case], false);
        }
    }

    #[test]
    fn shh_run_decode_sockets() {
        // Socket addresses are decoded with network firewalling only
        let log_dir = tempfile::tempdir().unwrap();
        for (shh_opts, decoded) in [(vec![], false), (vec!["-f"], true)] {
            let log = log_dir.path().join(format!("{decoded}.log"));
            Command::new(shh_bin())
                .arg("run")
                .args(shh_opts)
                .arg("-l")
                .arg(&log)
                .args([
                    "--",
                    "python3",
                    "-c",
                    "import socket; socket.socket().bind(('127.0.0.1', 0))",
                ])
                .unwrap();
            let trace = fs::read_to_string(&log).unwrap();
            assert!(trace.contains(" bind("));
            assert_eq!(trace.contains("<TCP:["), decoded);
        }
    }

    #[test]
    fn systemd_run_sendmsg_unix() {
        // Send a datagram to a Unix socket in /tmp named only to sendmsg
        let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
        let sock = sock_dir.path().join("sock");
        let receiver = UnixDatagram::bind(&sock).unwrap();
        // Empties the bounded socket queue, until an empty datagram
        let draining = thread::spawn(move || while receiver.recv(&mut [0]).unwrap() > 0 {});
        let cmd = [
            "python3",
            "-c",
            "import socket, sys; socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM).sendmsg([b'x'], [], 0, sys.argv[1])",
            sock.to_str().unwrap(),
        ];
        profile_and_run(&cmd, false);
        UnixDatagram::unbound()
            .unwrap()
            .send_to(&[], &sock)
            .unwrap();
        draining.join().unwrap();
    }

    #[test]
    fn systemd_run_sock_packet() {
        let cmd = [
            "python3",
            "-c",
            "import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW)",
        ];
        profile_and_run(&cmd, false);
    }

    #[test]
    fn systemd_run_syslog() {
        let cmd = ["dmesg", "-S"];
        profile_and_run(&cmd, false);
    }

    #[test]
    fn systemd_run_mknod() {
        // The virtiofs root, which can hold /tmp, refuses device nodes
        let tmp_dir = tempfile::tempdir_in("/mnt/tmp").unwrap();
        let path = tmp_dir.path().join("node");
        for args in [&["p"][..], &["b", "255", "255"]] {
            let cmd = [&["mknod", path.to_str().unwrap()], args].concat();
            profile_and_run_creating_paths(&cmd, &[&path]);
        }
    }

    #[test]
    fn systemd_run_script() {
        let mut script = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o755))
            .tempfile()
            .unwrap();
        script
            .write_all("#!/usr/bin/env sh\necho 'from a script'".as_bytes())
            .unwrap();
        let script_path = script.into_temp_path();
        profile_and_check_stdout(&[script_path.to_str().unwrap()], &["from a script"]);
    }

    #[test]
    fn systemd_run_curl() {
        let cmd = ["curl", "-k", "--max-time", "15", "https://example.com"];
        let probe = Command::new(cmd[0]).args(&cmd[1..]).output().unwrap();
        // Failures to resolve, connect or answer in time
        if matches!(probe.status.code(), Some(6 | 7 | 28)) {
            eprintln!("HTTPS unavailable, skipping");
            return;
        }
        probe.assert().success();
        profile_and_check_stdout(&cmd, &["<html"]);
    }

    #[test]
    fn systemd_run_ping_4() {
        profile_and_check_stdout(
            &["ping", "-c", "1", "-4", "127.0.0.1"],
            &["127.0.0.1 ping statistics ---\n1 packets transmitted, 1 received, 0% packet loss"],
        );
    }

    #[test]
    fn systemd_run_ping_6() {
        profile_and_check_stdout(
            &["ping", "-c", "1", "-6", "::1"],
            &["::1 ping statistics ---\n1 packets transmitted, 1 received, 0% packet loss"],
        );
    }

    fn del_netns(ns: &str) {
        let mut cmd = process::Command::new("ip");
        cmd.args(["netns", "del", ns]);
        assert!(cmd.status().unwrap().success());
        assert!(!fs::exists(format!("/run/netns/{ns}")).unwrap());
    }

    #[test]
    fn systemd_netns_create() {
        let ns = format!("t{}", rand::random::<u16>());
        let cmd = ["ip", "netns", "add", &ns];
        profile_and_run_with_cleanup(&cmd, &ALL_SHH_RUN_OPTS, || {
            assert!(fs::exists(format!("/run/netns/{ns}")).unwrap());
            del_netns(&ns);
        });
    }

    /// Profile and run a command sending a signal to its child as a system and user service, checking the child's
    /// return code
    fn kill_child(sig: &str, rc: &str) {
        let code = format!(
            "import signal, subprocess; p = subprocess.Popen((\"sleep\", \"0.5s\")); p.send_signal(signal.SIG{sig}); p.wait(); print(f\"rc={{p.returncode}}\")",
        );
        profile_and_check_stdout(&["python3", "-c", &code], &[rc]);
    }

    #[test]
    fn systemd_kill_sigurg() {
        kill_child("URG", "0");
    }

    #[test]
    fn systemd_kill_sigkill() {
        kill_child("KILL", "-9");
    }

    #[test]
    fn systemd_run_ptrace_attach() {
        // Attach to and detach from a different user's process, requiring CAP_SYS_PTRACE
        let script = r#"
import ctypes, os, sys

# Request values from <sys/ptrace.h>
PTRACE_ATTACH = 16
PTRACE_DETACH = 17

libc = ctypes.CDLL("libc.so.6", use_errno=True)

def ptrace(request, pid):
    if libc.ptrace(request, pid, None, None) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))

target_pid = int(sys.argv[1])
ptrace(PTRACE_ATTACH, target_pid)
# Attaching stops the target, it must be waited for before it can be detached
os.waitpid(target_pid, 0)
ptrace(PTRACE_DETACH, target_pid)
"#;
        profile_and_run(&["python3", "-c", script, &oldest_test_user_pid()], false);
    }

    #[test]
    fn systemd_run_inspect_process() {
        // Access other processes through ptrace access checks, requiring CAP_SYS_PTRACE for PID 1, whose permitted
        // capabilities are full, and for a child with other user and group IDs
        let script = r#"
import ctypes, fcntl, os, sys

# Values from x86_64 <sys/syscall.h>
SYS_migrate_pages = 256
SYS_move_pages = 279
SYS_pidfd_getfd = 438
# Value from <linux/pidfd.h>
PIDFD_GET_NET_NAMESPACE = 0xff04

libc = ctypes.CDLL(None, use_errno=True)


def check(ret):
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return ret


def read_entries(pid):
    os.readlink(f"/proc/{pid}/exe")
    with open(f"/proc/{pid}/io", "rb") as f:
        f.read()


kind = sys.argv[1]
if kind == "procfs":
    read_entries(1)
elif kind == "child_procfs":
    ready_r, ready_w = os.pipe()
    done_r, done_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(done_w)
        os.setgroups([])
        os.setresgid(65534, 65534, 65534)
        os.setresuid(65534, 65534, 65534)
        os.write(ready_w, b"x")
        # Exit once the parent closes its end
        os.read(done_r, 1)
        os._exit(0)
    os.close(ready_w)
    if os.read(ready_r, 1) != b"x":
        raise RuntimeError("Child exited before reporting readiness")
    read_entries(pid)
    os.close(done_w)
    os.waitpid(pid, 0)
elif kind == "pidfd_getfd":
    os.close(check(libc.syscall(SYS_pidfd_getfd, os.pidfd_open(1), 0, 0)))
elif kind == "setns":
    os.setns(os.pidfd_open(1), os.CLONE_NEWNET)
elif kind == "pidfd_ioctl":
    os.close(fcntl.ioctl(os.pidfd_open(1), PIDFD_GET_NET_NAMESPACE))
elif kind == "migrate_pages":
    # Move pages from and to the first node
    nodes = ctypes.c_ulong(1)
    check(libc.syscall(SYS_migrate_pages, 1, 2, ctypes.byref(nodes), ctypes.byref(nodes)))
elif kind == "move_pages":
    # Query the node of an unmapped page
    page, status = ctypes.c_void_p(0), ctypes.c_int(0)
    check(libc.syscall(SYS_move_pages, 1, 1, ctypes.byref(page), None, ctypes.byref(status), 0))
else:
    raise ValueError(kind)
"#;
        let mut kinds = vec![
            "procfs",
            "child_procfs",
            "pidfd_getfd",
            "setns",
            "migrate_pages",
            "move_pages",
        ];
        // Decoded by strace from 7.1
        if kernel_version() >= (6, 11) && strace_version() >= (7, 1) {
            kinds.push("pidfd_ioctl");
        } else {
            eprintln!("Kernel or strace without pidfd namespace ioctls, skipping them");
        }
        for kind in kinds {
            profile_and_run(&["python3", "-c", script, kind], false);
        }
    }

    #[test]
    fn systemd_run_process_madvise() {
        // Advise the kernel on how a non-dumpable child uses its memory, requiring CAP_SYS_NICE, and access to the
        // child through CAP_SYS_PTRACE or CAP_PERFMON in a service of the test user, which lacks CAP_SYS_ADMIN
        let script = r#"
import ctypes, mmap, os

# Values from x86_64 <sys/syscall.h>, <linux/mman.h> and <linux/prctl.h>
SYS_process_madvise = 440
MADV_COLD = 20
PR_SET_DUMPABLE = 4

libc = ctypes.CDLL(None, use_errno=True)


def check(ret):
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


class Iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]


# The child's copy of the page is at the same address
page = mmap.mmap(-1, mmap.PAGESIZE)
iov = Iovec(ctypes.addressof(ctypes.c_char.from_buffer(page)), mmap.PAGESIZE)
ready_r, ready_w = os.pipe()
done_r, done_w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(done_w)
    check(libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0))
    os.close(ready_w)
    # Exit once the parent closes its end
    os.read(done_r, 1)
    os._exit(0)
os.close(ready_w)
os.close(done_r)
os.read(ready_r, 1)
check(libc.syscall(SYS_process_madvise, os.pidfd_open(pid), ctypes.byref(iov), 1, MADV_COLD, 0))
os.close(done_w)
os.waitpid(pid, 0)
"#;
        let cmd = ["python3", "-c", script];
        profile_and_run(&cmd, false);
        profile_and_run_as_test_user(&cmd, &["AmbientCapabilities=CAP_SYS_NICE CAP_SYS_PTRACE"]);
        // CAP_PERFMON grants access to the memory of another process from 6.15
        if kernel_version() >= (6, 15) {
            profile_and_run_as_test_user(&cmd, &["AmbientCapabilities=CAP_SYS_NICE CAP_PERFMON"]);
        }
    }

    #[test]
    fn systemd_run_inspect_process_perfmon() {
        // Read the memory map of a non-dumpable child through CAP_PERFMON in a service of the test user, which lacks
        // CAP_SYS_ADMIN
        if kernel_version() < (6, 15) {
            eprintln!("Kernel without CAP_PERFMON access to other process memory, skipping");
            return;
        }
        let script = r#"
import ctypes, os

# Value from <linux/prctl.h>
PR_SET_DUMPABLE = 4

libc = ctypes.CDLL(None, use_errno=True)
ready_r, ready_w = os.pipe()
done_r, done_w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(done_w)
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    os.close(ready_w)
    # Exit once the parent closes its end
    os.read(done_r, 1)
    os._exit(0)
os.close(ready_w)
os.close(done_r)
os.read(ready_r, 1)
with open(f"/proc/{pid}/maps", "rb") as f:
    f.read()
os.close(done_w)
os.waitpid(pid, 0)
"#;
        profile_and_run_as_test_user(
            &["python3", "-c", script],
            &["AmbientCapabilities=CAP_PERFMON"],
        );
    }

    #[test]
    fn systemd_run_perf_event_open() {
        // Open a perf event on a non-dumpable child, requiring CAP_SYS_PTRACE in a service of the test user, which
        // lacks CAP_SYS_ADMIN and CAP_PERFMON
        let paranoid_path = "/proc/sys/kernel/perf_event_paranoid";
        // Debian kernels default to level 3, refusing the call without CAP_SYS_ADMIN
        if fs::read_to_string(paranoid_path)
            .unwrap()
            .trim()
            .parse::<i32>()
            .unwrap()
            > 2
        {
            fs::write(paranoid_path, "2").unwrap();
        }
        let script = r#"
import ctypes, os, struct

# Values from x86_64 <sys/syscall.h>, <linux/perf_event.h> and <linux/prctl.h>
SYS_perf_event_open = 298
PERF_TYPE_SOFTWARE = 1
PERF_COUNT_SW_TASK_CLOCK = 1
PERF_ATTR_SIZE_VER0 = 64
PERF_FLAG_FD_CLOEXEC = 8
PR_SET_DUMPABLE = 4
# Bits of the flags field of struct perf_event_attr, at offset 40
DISABLED, EXCLUDE_KERNEL, EXCLUDE_HV = 1 << 0, 1 << 5, 1 << 6

libc = ctypes.CDLL(None, use_errno=True)


def check(ret):
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return ret


attr = ctypes.create_string_buffer(PERF_ATTR_SIZE_VER0)
struct.pack_into("<IIQ", attr, 0, PERF_TYPE_SOFTWARE, PERF_ATTR_SIZE_VER0, PERF_COUNT_SW_TASK_CLOCK)
struct.pack_into("<Q", attr, 40, DISABLED | EXCLUDE_KERNEL | EXCLUDE_HV)
ready_r, ready_w = os.pipe()
done_r, done_w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(done_w)
    check(libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0))
    os.close(ready_w)
    # Exit once the parent closes its end
    os.read(done_r, 1)
    os._exit(0)
os.close(ready_w)
os.close(done_r)
os.read(ready_r, 1)
os.close(check(libc.syscall(SYS_perf_event_open, attr, pid, -1, -1, PERF_FLAG_FD_CLOEXEC)))
os.close(done_w)
os.waitpid(pid, 0)
"#;
        profile_and_run_as_test_user(
            &["python3", "-c", script],
            &["AmbientCapabilities=CAP_SYS_PTRACE"],
        );
    }

    #[test]
    fn systemd_run_wake_lock() {
        // Take and release a wake lock, requiring CAP_BLOCK_SUSPEND
        if !fs::exists("/sys/power/wake_lock").unwrap() {
            eprintln!("Kernel built without CONFIG_PM_WAKELOCKS, skipping");
            return;
        }
        let cmd = [
            "sh",
            "-c",
            "echo shh-test > /sys/power/wake_lock && echo shh-test > /sys/power/wake_unlock",
        ];
        profile_and_run(&cmd, false);
    }

    #[test]
    fn systemd_run_rm() {
        // Remove a pre-existing file, a write to its directory
        let path = format!("/var/lib/shh-test-{}", rand::random::<u16>());
        let cmd = ["rm", &path];
        fs::write(&path, "").unwrap();
        for sd_opts in generate_options(&cmd, &ALL_SHH_RUN_OPTS) {
            fs::write(&path, "").unwrap();
            let _ = systemd_run(&cmd, &sd_opts, false);
            let _ = fs::remove_file(&path);
        }
    }

    #[test]
    fn systemd_run_creat() {
        // Create a file with the creat syscall, a write to its directory
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let path = dir.path().join("file");
        let cmd = [
            "python3",
            "-c",
            "import ctypes, sys; sys.exit(ctypes.CDLL(None).creat(sys.argv[1].encode(), 0o644) < 0)",
            path.to_str().unwrap(),
        ];
        profile_and_run_creating_paths(&cmd, &[&path]);
    }

    #[test]
    fn systemd_run_openat2() {
        // Create a file with the openat2 syscall, a write to its directory
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let path = dir.path().join("file");
        profile_and_run_creating_paths(&path_syscall_cmd("openat2", &path), &[&path]);
    }

    #[test]
    fn systemd_run_openat2_in_root() {
        // Open a file through a symlink of a root directory in /var/lib, the working directory, which the walk
        // reads
        let root = tempfile::tempdir_in("/var/lib").unwrap();
        fs::create_dir_all(root.path().join("usr/lib")).unwrap();
        create_entry("file", &root.path().join("usr/lib/file"));
        unix::fs::symlink("usr/lib", root.path().join("lib")).unwrap();
        let cmd = [
            "python3",
            "-c",
            OPENAT2_RESOLVE_SCRIPT,
            "RESOLVE_IN_ROOT",
            root.path().to_str().unwrap(),
            "/lib/file",
        ];
        profile_and_run(&cmd, false);
    }

    #[test]
    fn systemd_run_openat2_no_xdev() {
        // Open a pre-existing file in /var/lib, /home or /etc from the root directory, or under /proc/sys from
        // /proc, a walk crossing no mount of the profiling environment
        let var_lib_file = tempfile::NamedTempFile::new_in("/var/lib").unwrap();
        let var_lib_path = var_lib_file.path().to_str().unwrap();
        let home_file = tempfile::NamedTempFile::new_in("/home").unwrap();
        let etc_file = tempfile::NamedTempFile::new_in("/etc").unwrap();
        for (cwd, path, written) in [
            ("/", var_lib_path, &[][..]),
            ("/", home_file.path().to_str().unwrap(), &[]),
            // A write in /var/lib leaves ProtectSystem=full, which binds /etc onto itself
            ("/", etc_file.path().to_str().unwrap(), &[var_lib_path]),
            ("/proc", "sys/kernel/hostname", &[]),
        ] {
            let mut cmd = vec![
                "python3",
                "-c",
                OPENAT2_RESOLVE_SCRIPT,
                "RESOLVE_NO_XDEV",
                cwd,
                path,
            ];
            cmd.extend_from_slice(written);
            profile_and_run(&cmd, false);
        }
    }

    #[test]
    fn systemd_run_create_in_home() {
        // Write to /home or /root themselves, which ProtectHome=tmpfs mounts read only
        for dir in ["/home", "/root"] {
            let path = format!("{dir}/shh-test-{id}", id = rand::random::<u16>());
            profile_and_run_creating_paths(&["touch", &path], &[&path]);
        }
        profile_and_run(&["touch", "/home"], false);
        // Read a file in /home, which ProtectHome=read-only shows
        let home_file = tempfile::NamedTempFile::new_in("/home").unwrap();
        let cmd = ["cat", home_file.path().to_str().unwrap()];
        profile_and_run_requiring(&cmd, "ProtectHome=read-only");
    }

    #[test]
    fn systemd_run_tmpfile() {
        // Open an unnamed temporary file, a write to its directory, on the tmpfs of the test environment
        let dir = tempfile::tempdir_in("/mnt/tmp").unwrap();
        let cmd = [
            "python3",
            "-c",
            "import os, sys; os.open(sys.argv[1], os.O_TMPFILE | os.O_RDWR)",
            dir.path().to_str().unwrap(),
        ];
        profile_and_run(&cmd, false);
    }

    #[test]
    fn systemd_run_symlink() {
        // Create a symlink, a write to its directory
        let temp_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let path = temp_dir.path().join("link");
        let cmd = ["ln", "-s", "/dev/null", path.to_str().unwrap()];
        profile_and_run_creating_paths(&cmd, &[&path]);
    }

    #[test]
    fn systemd_run_mkfifo_through_symlink() {
        // Create a FIFO in /var/lib through a symlink in /tmp, a read of the symlink and a write to the directory
        // of its target
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let link_dir = tempfile::tempdir_in("/tmp").unwrap();
        let link = link_dir.path().join("link");
        unix::fs::symlink(dir.path(), &link).unwrap();
        let path = link.join("fifo");
        let cmd = ["mkfifo", path.to_str().unwrap()];
        profile_and_run_creating_paths(&cmd, &[dir.path().join("fifo")]);
    }

    #[test]
    fn systemd_run_create_through_dotdot() {
        // Create symlinks through paths containing `..`, including symlink targets, reading the exited directory
        // and writing to the resolved destination directory
        let target_dir = tempfile::tempdir_in("/tmp").unwrap();
        let inner_dir = target_dir.path().join("inner");
        fs::create_dir(&inner_dir).unwrap();
        fs::create_dir(target_dir.path().join("x")).unwrap();
        let link_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let link = link_dir.path().join("link");
        unix::fs::symlink(&inner_dir, &link).unwrap();
        let link_dotdot = link_dir.path().join("dotdot");
        unix::fs::symlink("link/../x", &link_dotdot).unwrap();
        for (path, created) in [
            (inner_dir.join("../x/new"), target_dir.path().join("x/new")),
            (link.join("../new"), target_dir.path().join("new")),
            (link_dotdot.join("new"), target_dir.path().join("x/new")),
        ] {
            let cmd = ["ln", "-s", "/dev/null", path.to_str().unwrap()];
            profile_and_run_creating_paths(&cmd, &[&created]);
        }
    }

    #[test]
    fn systemd_run_create_through_nested_symlink_target() {
        // Create a symlink in /tmp through a symlink in /var/lib whose relative target starts with another
        // symlink, reads of both symlinks and a write to the directory of the final target
        let cache_dir = tempfile::tempdir_in("/tmp").unwrap();
        let subdir = cache_dir.path().join("subdir");
        fs::create_dir(&subdir).unwrap();
        let link_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let public = link_dir.path().join("public");
        unix::fs::symlink("bridge/subdir", &public).unwrap();
        unix::fs::symlink(cache_dir.path(), link_dir.path().join("bridge")).unwrap();
        let path = public.join("new");
        let cmd = ["ln", "-s", "/dev/null", path.to_str().unwrap()];
        profile_and_run_creating_paths(&cmd, &[subdir.join("new")]);
    }

    #[test]
    fn systemd_run_rename_through_nested_symlink_target() {
        // Rename a pre-existing file in /var/lib through a symlink whose target starts with another symlink, to
        // a directory on the same mount as the final source directory, through Python as `mv` falls back to
        // copying when the directories are on different mounts
        let tree = tempfile::tempdir_in("/var/lib").unwrap();
        let src_dir = tree.path().join("src");
        let dst_dir = tree.path().join("dst");
        fs::create_dir_all(src_dir.join("sub")).unwrap();
        fs::create_dir(&dst_dir).unwrap();
        let bridge = dst_dir.join("bridge");
        unix::fs::symlink(bridge.join("sub"), dst_dir.join("alias")).unwrap();
        unix::fs::symlink(&src_dir, &bridge).unwrap();
        let src = src_dir.join("sub/file");
        let src_alias = dst_dir.join("alias/file");
        let dst = dst_dir.join("new");
        let cmd = [
            "python3",
            "-c",
            "import os, sys; os.rename(sys.argv[1], sys.argv[2])",
            src_alias.to_str().unwrap(),
            dst.to_str().unwrap(),
        ];
        fs::write(&src, "").unwrap();
        for sd_opts in generate_options(&cmd, &ALL_SHH_RUN_OPTS) {
            fs::rename(&dst, &src).unwrap();
            let _ = systemd_run(&cmd, &sd_opts, false);
        }
        fs::remove_file(&dst).unwrap();
    }

    #[test]
    fn systemd_run_ln_hard() {
        // Hard link a pre-existing file, a read of the source, both directly in /tmp
        let src = tempfile::NamedTempFile::new_in("/tmp").unwrap();
        let dst = src.path().with_extension("dst");
        let cmd = ["ln", src.path().to_str().unwrap(), dst.to_str().unwrap()];
        profile_and_run_creating_paths(&cmd, &[&dst]);
    }

    #[test]
    fn systemd_run_link_rename_across_mounts() {
        // Hard link a pre-existing /etc file into /var/lib, and rename a file created in /var/tmp into /var/lib,
        // through Python as `mv` falls back to copying when the directories are on different mounts
        let src = tempfile::NamedTempFile::new_in("/etc").unwrap();
        let dst_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let link = dst_dir.path().join("link");
        let created = format!("/var/tmp/shh-test-{}", rand::random::<u16>());
        let renamed = dst_dir.path().join("renamed");
        let cmd = [
            "python3",
            "-c",
            "import os, sys; os.link(sys.argv[1], sys.argv[2]); open(sys.argv[3], 'w').close(); os.rename(sys.argv[3], sys.argv[4])",
            src.path().to_str().unwrap(),
            link.to_str().unwrap(),
            &created,
            renamed.to_str().unwrap(),
        ];
        profile_and_run_creating_paths(&cmd, &[&link, &renamed]);
    }

    #[test]
    fn systemd_run_mv_symlink() {
        // Rename a pre-existing symlink over another in /var/lib, a write to their directory, not to the
        // directory of their target
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let target_dir = dir.path().join("releases");
        let target = target_dir.join("target");
        let src = dir.path().join("new");
        let dst = dir.path().join("cur");
        fs::create_dir(&target_dir).unwrap();
        fs::write(&target, "").unwrap();
        unix::fs::symlink(&target, &dst).unwrap();
        let cmd = ["mv", "-T", src.to_str().unwrap(), dst.to_str().unwrap()];
        unix::fs::symlink(&target, &src).unwrap();
        for sd_opts in generate_options(&cmd, &ALL_SHH_RUN_OPTS) {
            unix::fs::symlink(&target, &src).unwrap();
            let _ = systemd_run(&cmd, &sd_opts, false);
        }
    }

    #[test]
    fn systemd_run_replace_executed_file() {
        // Run a pre-existing script in /var/lib, and replace, remove or move it or its directory, writes to
        // directories whose entries the service must not see as mount points, or holding them
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let tool_dir = dir.path().join("tools");
        let tool = tool_dir.join("tool");
        let new = tool_dir.join("new");
        let staging_dir = dir.path().join("staging");
        let old_dir = dir.path().join("old");
        let setup = || {
            for bin_dir in [&tool_dir, &staging_dir] {
                fs::create_dir_all(bin_dir).unwrap();
                let bin = bin_dir.join("tool");
                fs::write(&bin, "#!/bin/sh\n").unwrap();
                fs::set_permissions(&bin, Permissions::from_mode(0o755)).unwrap();
            }
            fs::write(&new, "").unwrap();
            if old_dir.exists() {
                fs::remove_dir_all(&old_dir).unwrap();
            }
        };
        let [tool_dir, tool, new, staging_dir, old_dir] =
            [&tool_dir, &tool, &new, &staging_dir, &old_dir].map(|p| p.to_str().unwrap());
        for script in [
            format!("{tool} && mv {new} {tool}"),
            format!("{tool} && rm {tool}"),
            format!("{tool} && rm -r {tool_dir}"),
            format!("{tool} && mv {tool_dir} {old_dir} && rm {old_dir}/tool"),
            format!(
                "mv {tool_dir} {old_dir} && mv {staging_dir} {tool_dir} && {tool} && rm -r {old_dir}"
            ),
        ] {
            let cmd = ["sh", "-c", &script];
            setup();
            for sd_opts in generate_options(&cmd, &ALL_SHH_RUN_OPTS) {
                setup();
                let _ = systemd_run(&cmd, &sd_opts, false);
            }
        }
    }

    #[test]
    fn systemd_run_rename_exchange() {
        // Exchange a file created directly in /tmp with a pre-existing one, a read of the latter
        let file = tempfile::NamedTempFile::new_in("/tmp").unwrap();
        profile_and_run_creating_paths(
            &path_syscall_cmd("rename-exchange", file.path()),
            &[file.path().with_extension("new")],
        );
    }

    /// Profile and run commands creating an entry of each kind over a held one of a type, as a system service
    fn create_held(type_: &str, kinds: &[&str]) {
        // Create an entry held directly in /tmp, which the service must see; link and rename sources are created
        // by the command
        for kind in kinds {
            let path = format!("/tmp/shh-test-{id}", id = rand::random::<u16>());
            let src = format!("{path}.src");
            create_entry(type_, Path::new(&path));
            let cmd = [
                "python3",
                "-c",
                CREATE_ENTRY_SCRIPT,
                kind,
                &path,
                &src,
                "held",
            ];
            profile_and_run_with_cleanup(&cmd, &ALL_SHH_RUN_OPTS, || {
                let _ = fs::remove_file(&src);
            });
            remove_entry(Path::new(&path));
        }
    }

    #[test]
    fn systemd_run_create_held_file() {
        create_held("file", &["open", "link", "rename", "open-replace"]);
    }

    #[test]
    fn systemd_run_create_held_dir() {
        create_held("dir", &["mkdir", "mkdir-p"]);
    }

    #[test]
    fn systemd_run_create_held_symlink() {
        create_held("symlink", &["symlink"]);
    }

    #[test]
    fn systemd_run_create_held_fifo() {
        create_held("fifo", &["mknod", "mkfifo"]);
    }

    /// Profile and run commands creating an entry of each kind where one of a type is held during profiling only,
    /// as a system service
    fn create_held_then_free(type_: &str, kinds: &[&str]) {
        // Create an entry in /var/lib held during profiling only, a write to its directory; link and rename
        // sources are created by the command in another directory
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let src_dir = dir.path().join("src");
        let dst_dir = dir.path().join("dst");
        fs::create_dir(&src_dir).unwrap();
        fs::create_dir(&dst_dir).unwrap();
        let src = src_dir.join("file");
        let path = dst_dir.join("entry");
        for kind in kinds {
            let cmd = [
                "python3",
                "-c",
                CREATE_ENTRY_SCRIPT,
                kind,
                path.to_str().unwrap(),
                src.to_str().unwrap(),
                "free",
            ];
            create_entry(type_, &path);
            profile_and_run_with_cleanup(&cmd, &ALL_SHH_RUN_OPTS, || {
                // Held during profiling, created by the service
                remove_entry(&path);
                let _ = fs::remove_file(&src);
            });
        }
    }

    #[test]
    fn systemd_run_create_held_then_free_file() {
        create_held_then_free("file", &["open", "link", "rename"]);
    }

    #[test]
    fn systemd_run_create_held_then_free_symlink() {
        create_held_then_free("symlink", &["open", "symlink"]);
    }

    #[test]
    fn systemd_run_create_held_then_free_dir() {
        create_held_then_free("dir", &["mkdir"]);
    }

    #[test]
    fn systemd_run_create_held_then_free_fifo() {
        create_held_then_free("fifo", &["mknod", "mkfifo"]);
    }

    /// Profile and run commands failing on an entry held at a path, as a system service
    fn fail_on_held_entry(path: &Path) {
        // Fail on an entry held during profiling and the run, which the service must see: a non-empty directory to
        // remove or to rename an empty one onto, or a socket path to bind, directly in /tmp or in /var/lib
        // Python script expecting to fail on an existing entry
        let script = "
import errno, os, socket, sys

kind, path, src = sys.argv[1:]
expected = errno.EADDRINUSE if kind == 'bind' else errno.ENOTEMPTY
try:
    if kind == 'rmdir':
        os.rmdir(path)
    elif kind == 'rename':
        os.rename(src, path)
    elif kind == 'bind':
        socket.socket(socket.AF_UNIX).bind(path)
    else:
        raise ValueError(kind)
except OSError as e:
    if e.errno != expected:
        raise
else:
    sys.exit(1)
";
        let src = path.with_extension("src");
        for kind in ["rmdir", "rename", "bind"] {
            if kind == "bind" {
                UnixListener::bind(path).unwrap();
            } else {
                create_entry("dir", path);
                create_entry("file", &path.join("file"));
            }
            if kind == "rename" {
                create_entry("dir", &src);
            }
            let cmd = [
                "python3",
                "-c",
                script,
                kind,
                path.to_str().unwrap(),
                src.to_str().unwrap(),
            ];
            profile_and_run_with_opts(&cmd, &ALL_SHH_RUN_OPTS, false);
            remove_entry(path);
            if kind == "rename" {
                remove_entry(&src);
            }
        }
    }

    #[test]
    fn systemd_run_fail_on_held_entry_tmp() {
        let tmp_name = tempfile::NamedTempFile::new_in("/tmp").unwrap();
        fail_on_held_entry(&tmp_name.path().with_extension("entry"));
    }

    #[test]
    fn systemd_run_fail_on_held_entry_var_lib() {
        let var_lib_dir = tempfile::tempdir_in("/var/lib").unwrap();
        fail_on_held_entry(&var_lib_dir.path().join("entry"));
    }

    #[test]
    fn systemd_run_remove_absent() {
        // Remove an absent entry, or rename one across two directories, in /var/lib, which the service must see
        // absent rather than on a read-only mount
        // Python script expecting to fail on an absent entry
        let script = "
import os, sys

kind, path, dst = sys.argv[1:]
try:
    if kind == 'unlink':
        os.unlink(path)
    elif kind == 'rmdir':
        os.rmdir(path)
    elif kind == 'rename':
        os.rename(path, dst)
    else:
        raise ValueError(kind)
except FileNotFoundError:
    pass
else:
    sys.exit(1)
";
        let var_lib_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let src_dir = var_lib_dir.path().join("src");
        let dst_dir = var_lib_dir.path().join("dst");
        create_entry("dir", &src_dir);
        create_entry("dir", &dst_dir);
        let absent = var_lib_dir.path().join("absent");
        let src = src_dir.join("absent");
        let dst = dst_dir.join("new");
        for (kind, path) in [("unlink", &absent), ("rmdir", &absent), ("rename", &src)] {
            let cmd = [
                "python3",
                "-c",
                script,
                kind,
                path.to_str().unwrap(),
                dst.to_str().unwrap(),
            ];
            profile_and_run(&cmd, false);
        }
    }

    #[test]
    fn systemd_run_absent_xattr() {
        // Remove or replace an absent attribute of a file in /var/lib, which the service must see absent rather
        // than on a read-only mount
        // Python script expecting to fail on an absent attribute
        let script = "
import errno, os, sys

kind, path = sys.argv[1:]
try:
    if kind == 'removexattr':
        os.removexattr(path, 'user.absent')
    elif kind == 'setxattr':
        os.setxattr(path, 'user.absent', b'', os.XATTR_REPLACE)
    else:
        raise ValueError(kind)
except OSError as e:
    if e.errno != errno.ENODATA:
        raise
else:
    sys.exit(1)
";
        let file = tempfile::NamedTempFile::new_in("/var/lib").unwrap();
        for kind in ["removexattr", "setxattr"] {
            let cmd = ["python3", "-c", script, kind, file.path().to_str().unwrap()];
            profile_and_run(&cmd, false);
        }
    }

    #[test]
    fn systemd_run_xattrat() {
        // Set an attribute, and remove an absent one, of a file in /var/lib, with the syscalls taking a directory
        // descriptor
        if kernel_version() < (6, 13) {
            eprintln!("Kernel without setxattrat and removexattrat, skipping");
            return;
        }
        let file = tempfile::NamedTempFile::new_in("/var/lib").unwrap();
        for kind in ["setxattrat", "removexattrat"] {
            profile_and_run(&path_syscall_cmd(kind, file.path()), false);
        }
    }

    #[test]
    fn systemd_run_file_setattr() {
        // Set the attributes of a file on the tmpfs of the test environment to their current, zero, values
        // Decoded by strace from 6.17
        if kernel_version() < (6, 17) || strace_version() < (6, 17) {
            eprintln!("Kernel or strace without file_setattr, skipping");
            return;
        }
        let file = tempfile::NamedTempFile::new_in("/mnt/tmp").unwrap();
        profile_and_run(&path_syscall_cmd("file_setattr", file.path()), false);
    }

    #[test]
    fn systemd_run_fd_write() {
        // Change the metadata of a file opened read-only, on the tmpfs of the test environment
        let file = tempfile::NamedTempFile::new_in("/mnt/tmp").unwrap();
        for kind in [
            "fchmod",
            "fchown",
            "fremovexattr",
            "fsetxattr",
            "ioctl-fssetxattr",
            "ioctl-setflags",
        ] {
            profile_and_run(&path_syscall_cmd(kind, file.path()), false);
        }
    }

    /// Profile and run commands making a syscall of each kind on the `file` or `link` entry of a directory, as a
    /// system service
    fn read_path(cases: &[(&str, &str)]) {
        // Query a file on the tmpfs of the test environment, or a symlink to it, with a single syscall
        let dir = tempfile::tempdir_in("/mnt/tmp").unwrap();
        create_entry("file", &dir.path().join("file"));
        unix::fs::symlink("file", dir.path().join("link")).unwrap();
        for &(kind, entry) in cases {
            let supported = match kind {
                "getxattrat" | "listxattrat" => kernel_version() >= (6, 13),
                // Decoded by strace from 6.17
                "file_getattr" => kernel_version() >= (6, 17) && strace_version() >= (6, 17),
                _ => true,
            };
            if !supported {
                eprintln!("Kernel or strace without {kind}, skipping");
                continue;
            }
            profile_and_run(&path_syscall_cmd(kind, &dir.path().join(entry)), false);
        }
    }

    #[test]
    fn systemd_run_read_path_access() {
        read_path(&[
            ("access", "file"),
            ("faccessat", "file"),
            ("faccessat2", "file"),
        ]);
    }

    #[test]
    fn systemd_run_read_path_xattr() {
        read_path(&[
            ("getxattr", "file"),
            ("getxattrat", "file"),
            ("lgetxattr", "link"),
            ("listxattr", "file"),
            ("listxattrat", "file"),
            ("llistxattr", "link"),
        ]);
    }

    #[test]
    fn systemd_run_read_path_readlink() {
        read_path(&[
            ("readlink", "link"),
            ("readlink-file", "file"),
            ("readlinkat", "link"),
        ]);
    }

    #[test]
    fn systemd_run_read_path_metadata() {
        read_path(&[
            ("file_getattr", "file"),
            ("name_to_handle_at", "file"),
            ("name_to_handle_at-size", "file"),
            ("statfs", "file"),
            ("statx", "file"),
        ]);
    }

    #[test]
    fn systemd_run_read_path_watch() {
        read_path(&[("fanotify_mark", "file"), ("inotify_add_watch", "file")]);
    }

    #[test]
    fn systemd_run_lstat_symlink() {
        // Query a symlink in /var/lib without following it to its target in /tmp, which PrivateTmp= hides
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let target = tempfile::NamedTempFile::new_in("/tmp").unwrap();
        let link = dir.path().join("link");
        unix::fs::symlink(target.path(), &link).unwrap();
        for kind in ["lstat", "newfstatat-nofollow"] {
            profile_and_run_requiring(&path_syscall_cmd(kind, &link), "PrivateTmp=");
        }
    }

    #[test]
    fn systemd_run_lookup_dir() {
        // Look a directory up with a single syscall that does not open it for I/O
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        for kind in ["chdir", "chroot"] {
            profile_and_run(&path_syscall_cmd(kind, dir.path()), false);
        }
        // Without the SystemCallFilter= of an shh built on a newer systemd than the one running, which can deny
        // open_tree
        let cmd = path_syscall_cmd("open_tree", dir.path());
        profile_and_run_with_opts(
            &cmd,
            &[vec!["-w", "--systemd-options", "InaccessiblePaths"]],
            false,
        );
    }

    #[test]
    fn systemd_run_working_directory() {
        // Start in a working directory the command never names, or names only through a missing directory in it
        for parent in ["/var/lib", "/home", "/tmp", "/dev/shm"] {
            let dir = tempfile::tempdir_in(parent).unwrap();
            let working_dir = format!("WorkingDirectory={dir}", dir = dir.path().to_str().unwrap());
            for cmd in [["true"].as_slice(), &["rm", "-f", "missing/entry"]] {
                for mut sd_opts in
                    generate_service_options(dir.path(), &[cmd], &[], &ALL_SHH_RUN_OPTS)
                {
                    sd_opts.push(working_dir.clone());
                    let _ = systemd_run(cmd, &sd_opts, false);
                }
            }
        }
    }

    #[test]
    fn systemd_run_mount_device() {
        // Mount a filesystem image attached to a loop device, which only the mount calls name, through a symlink
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let image = dir.path().join("image");
        let target = dir.path().join("mnt");
        fs::create_dir(&target).unwrap();
        Command::new("mkfs.ext4")
            .arg("-q")
            .arg(&image)
            .arg("16M")
            .unwrap();
        let losetup = Command::new("losetup")
            .args(["--find", "--show"])
            .arg(&image)
            .unwrap();
        let device = str::from_utf8(&losetup.stdout).unwrap().trim_end();
        // A symlink to the device by the longest source path fsconfig accepts, 255 bytes
        let name_len = 255 - dir.path().as_os_str().len() - 1;
        let alias = dir.path().join("d".repeat(name_len));
        unix::fs::symlink(device, &alias).unwrap();
        for api in ["mount", "fsconfig"] {
            let cmd = [
                "python3",
                "-c",
                MOUNT_FS_SCRIPT,
                api,
                "ext4",
                alias.to_str().unwrap(),
                "ro",
                target.to_str().unwrap(),
            ];
            profile_and_run(&cmd, false);
        }
        Command::new("losetup").args(["--detach", device]).unwrap();
    }

    #[test]
    fn systemd_run_mount_overlay() {
        // Mount overlays whose layers only the mount calls name, one of them in /tmp
        let var_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let tmp_dir = tempfile::tempdir_in("/tmp").unwrap();
        // Upper and work directories need a filesystem supporting them, the command creates them
        let upper_dir = tempfile::tempdir_in("/mnt/tmp").unwrap();
        let [target, lower, long_lower, tmp_lower, upper, work] = [
            var_dir.path().join("mnt"),
            var_dir.path().join("lower"),
            // Puts the next layer past byte 256 of the mount data
            var_dir.path().join("l".repeat(250)),
            tmp_dir.path().join("lower"),
            upper_dir.path().join("upper"),
            upper_dir.path().join("work"),
        ];
        for dir in [&target, &lower, &long_lower, &tmp_lower] {
            fs::create_dir(dir).unwrap();
        }
        let [target, lower, long_lower, tmp_lower, upper, work] =
            [&target, &lower, &long_lower, &tmp_lower, &upper, &work].map(|p| p.to_str().unwrap());
        let upper_opts = format!("upperdir={upper},workdir={work}");
        for (api, options, dirs) in [
            ("mount", format!("lowerdir={lower}:{tmp_lower}"), vec![]),
            (
                "fsconfig",
                format!("lowerdir+={lower},lowerdir+={tmp_lower}"),
                vec![],
            ),
            (
                "mount",
                format!("lowerdir={tmp_lower},{upper_opts}"),
                vec![upper, work],
            ),
            (
                "fsconfig",
                format!("lowerdir+={tmp_lower},{upper_opts}"),
                vec![upper, work],
            ),
            (
                "mount",
                format!("lowerdir={long_lower}:{tmp_lower}"),
                vec![],
            ),
        ] {
            let mut cmd = vec![
                "python3",
                "-c",
                MOUNT_FS_SCRIPT,
                api,
                "overlay",
                "overlay",
                &options,
                target,
            ];
            cmd.extend(dirs);
            profile_and_run(&cmd, false);
        }
    }

    #[test]
    fn systemd_run_stat_large_inode() {
        // Read the metadata of a file in /home whose inode number exceeds i64::MAX
        let target = tempfile::tempdir_in("/home").unwrap();
        // The second lower filesystem supplies the high inode bit
        let first = tempfile::tempdir_in("/mnt/tmp").unwrap();
        let second = tempfile::tempdir_in("/run").unwrap();
        fs::write(second.path().join("file"), "").unwrap();
        let file = target.path().join("file");
        let [target, first, second] =
            [target.path(), first.path(), second.path()].map(|p| p.to_str().unwrap());
        let options = format!("xino=on,lowerdir={first}:{second}");
        Command::new("mount")
            .args(["-t", "overlay", "-o", &options, "overlay", target])
            .unwrap();
        assert!(fs::metadata(&file).unwrap().ino() > i64::MAX.cast_unsigned());
        profile_and_run_requiring(&["stat", file.to_str().unwrap()], "ProtectHome=read-only");
        Command::new("umount").arg(target).unwrap();
    }

    #[test]
    fn systemd_run_mount_propagation() {
        // Make a private mount in /var/lib shared, which the host must see once the service ends
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let [group, target] = ["group", "target"].map(|name| dir.path().join(name));
        fs::create_dir(&group).unwrap();
        fs::create_dir(&target).unwrap();
        let [group, target] = [&group, &target].map(|p| p.to_str().unwrap());
        // A shared tmpfs, and a private bind mount of it, which move_mount can make join its peer group
        for args in [
            ["-t", "tmpfs", "tmpfs", group].as_slice(),
            &["--bind", group, target],
            &["--make-shared", group],
            &["--make-private", target],
        ] {
            Command::new("mount").args(args).unwrap();
        }
        let mut syscalls = vec!["mount", "mount_setattr", "move_mount"];
        // Decoded by strace from 6.15
        if kernel_version() >= (6, 15) && strace_version() >= (6, 15) {
            syscalls.push("open_tree_attr");
        } else {
            eprintln!("Kernel or strace without open_tree_attr, skipping it");
        }
        for syscall in syscalls {
            let cmd = ["python3", "-c", MOUNT_SHARED_SCRIPT, syscall, target, group];
            // Each step leaves the target shared, and the next one starts from a private target
            profile_and_run_with_cleanup(&cmd, &ALL_SHH_RUN_OPTS, || {
                let findmnt = Command::new("findmnt")
                    .args(["-n", "-o", "PROPAGATION", target])
                    .unwrap();
                assert_eq!(
                    str::from_utf8(&findmnt.stdout).unwrap().trim_end(),
                    "shared"
                );
                Command::new("mount")
                    .args(["--make-private", target])
                    .unwrap();
            });
        }
        Command::new("umount").args([target, group]).unwrap();
    }

    #[test]
    fn systemd_run_chroot_create() {
        // Make a directory by absolute path inside a new root
        let jail = tempfile::tempdir_in("/var/lib").unwrap();
        fs::create_dir(jail.path().join("sub")).unwrap();
        profile_and_run(&path_syscall_cmd("chroot-mkdir", jail.path()), false);
    }

    #[test]
    fn systemd_run_pivot_root() {
        // Make a directory and execute a program by absolute paths inside a directory bound onto itself, after
        // pivoting into it
        let jail = tempfile::tempdir_in("/var/lib").unwrap();
        fs::create_dir(jail.path().join("sub")).unwrap();
        compile_static_true(&jail.path().join("true"));
        profile_and_run_with_opts(
            &path_syscall_cmd("pivot-root", jail.path()),
            &shh_run_opts_no_exec_paths(),
            false,
        );
    }

    #[test]
    fn systemd_run_pivot_root_chroot() {
        // Execute a host program bound inside a directory bound onto itself, after pivoting into it and taking the
        // working directory as root
        let jail = tempfile::tempdir_in("/var/lib").unwrap();
        for dir in ["usr", "old"] {
            fs::create_dir(jail.path().join(dir)).unwrap();
        }
        // The dynamic loader of the program is looked up through them
        for link in ["lib", "lib64"] {
            let target = fs::read_link(Path::new("/").join(link)).unwrap();
            unix::fs::symlink(target, jail.path().join(link)).unwrap();
        }
        profile_and_run_with_opts(
            &path_syscall_cmd("pivot-root-chroot", jail.path()),
            &shh_run_opts_no_exec_paths(),
            false,
        );
    }

    #[test]
    fn systemd_run_pivot_root_created() {
        // Make a directory holding a program, pivot into it bound onto itself, then execute the program
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        compile_static_true(&dir.path().join("true"));
        let jail = dir.path().join("jail");
        profile_and_run_with_cleanup(
            &path_syscall_cmd("pivot-root-created", &jail),
            &shh_run_opts_no_exec_paths(),
            || remove_entry(&jail),
        );
    }

    #[test]
    fn systemd_run_exec_created() {
        // Execute a file copied into a directory, and a file of a directory made then renamed
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let dir_path = dir.path().to_str().unwrap();
        for (script, created) in [
            (format!("cp /bin/true {dir_path}/t && {dir_path}/t"), "t"),
            (
                format!(
                    "mkdir -p {dir_path}/s/bin && cp /bin/true {dir_path}/s/bin/t && mv {dir_path}/s {dir_path}/f && {dir_path}/f/bin/t"
                ),
                "f",
            ),
        ] {
            let created = dir.path().join(created);
            profile_and_run_with_cleanup(
                &["sh", "-c", &script],
                &shh_run_opts_no_exec_paths(),
                || remove_entry(&created),
            );
        }
    }

    #[test]
    fn systemd_run_list_usr_mkdir() {
        // List /usr, which then gets no separate mount, and make a directory below /var/lib, which gives
        // ProtectSystem=full
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        profile_and_run(&path_syscall_cmd("list-usr-mkdir", dir.path()), false);
    }

    #[test]
    fn systemd_run_path_syntax_characters() {
        // Read and execute files in directories named with characters of the unit file syntax, and create a file in a
        // directory below each, then do so with characters unsupported in option values
        for names in [
            &["a:b", "s p", "t ", "b\\s", "x\\x2dy", "p%n"][..],
            &["q'x", "d\"q", "t\tb", "n\nl"],
        ] {
            let dir = tempfile::tempdir_in("/var/lib").unwrap();
            let dirs: Vec<_> = names
                .iter()
                .map(|name| {
                    let path = dir.path().join(name);
                    fs::create_dir_all(path.join("w")).unwrap();
                    fs::write(path.join("f"), []).unwrap();
                    fs::write(path.join("x"), "#!/bin/sh\n").unwrap();
                    fs::set_permissions(path.join("x"), Permissions::from_mode(0o755)).unwrap();
                    path.into_os_string().into_string().unwrap()
                })
                .collect();
            let script =
                r#"for d in "$@"; do cat "$d/f" && "$d/x" && touch "$d/w/g" || exit 1; done"#;
            let cmd: Vec<_> = ["sh", "-c", script, "sh"]
                .into_iter()
                .chain(dirs.iter().map(String::as_str))
                .collect();
            profile_and_run_with_cleanup(&cmd, &shh_run_opts_no_exec_paths(), || {
                for path in &dirs {
                    fs::remove_file(Path::new(path).join("w/g")).unwrap();
                }
            });
        }
    }

    #[test]
    fn systemd_run_chdir_fork() {
        // Make a relative directory after a child process changed its own working directory
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        profile_and_run(&path_syscall_cmd("chdir-fork", dir.path()), false);
    }

    #[test]
    fn systemd_run_chdir_thread_exec() {
        // Make a relative directory from a program executed by a thread that changed its working directory
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        profile_and_run(&path_syscall_cmd("chdir-thread-exec", dir.path()), false);
    }

    #[test]
    fn systemd_run_thread_exec() {
        // Execute a program from a thread other than the process leader
        profile_and_run_with_opts(
            &path_syscall_cmd("thread-exec", Path::new("/usr/bin/true")),
            &shh_run_opts_no_exec_paths(),
            false,
        );
    }

    #[test]
    fn systemd_run_chdir_vfork() {
        // Make a relative directory from a vfork child that changed its working directory
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        profile_and_run(&path_syscall_cmd("chdir-vfork", dir.path()), false);
    }

    #[test]
    fn systemd_run_pidns_fork() {
        // Make a relative directory from a child forked inside a new PID namespace
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        profile_and_run(&path_syscall_cmd("pidns-fork", dir.path()), false);
    }

    #[test]
    fn systemd_run_setns_mount_namespace() {
        // Make directories by absolute and relative path after a mount namespace join from a new root and working
        // directory
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        profile_and_run(&path_syscall_cmd("setns-mnt", dir.path()), false);
    }

    #[test]
    fn systemd_run_32bit_abi() {
        // 32-bit x86 programs making one syscall named differently from its x86_64 call on a pre-existing file, in
        // the tmpfs of the test environment for an inode number fitting in the 16 bits of oldstat
        let bin_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let bin = bin_dir.path().join("syscall_32bit");
        compile_c(SYSCALL_32BIT_SRC, &["-m32"], &bin);
        let file = tempfile::NamedTempFile::new_in("/mnt/tmp").unwrap();
        for kind in [
            "chown32",
            "fchown32",
            "fstatat64",
            "ioctl-setflags32",
            "lchown32",
            "lstat64",
            "oldlstat",
            "oldstat",
            "stat64",
            "statfs64",
            "truncate64",
            "utimensat_time64",
        ] {
            let cmd = [bin.to_str().unwrap(), kind, file.path().to_str().unwrap()];
            profile_and_run(&cmd, false);
        }
    }

    #[test]
    fn systemd_run_compat_syscall() {
        // A 64-bit x86 program making a syscall through the 32-bit x86 or x32 ABI
        let bin_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let bin = bin_dir.path().join("compat_syscall");
        compile_c(COMPAT_SYSCALL_SRC, &[], &bin);
        for abi in ["ia32", "x32"] {
            profile_and_run(&[bin.to_str().unwrap(), abi], false);
        }
    }

    #[test]
    fn systemd_run_io_uring_mkdir() {
        // Make then remove a directory in /var/lib from a program doing so only if it cannot create an io_uring ring
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let bin = dir.path().join("io_uring_mkdir");
        compile_c(IO_URING_MKDIR_SRC, &[], &bin);
        let created = dir.path().join("created");
        let cmd = [bin.to_str().unwrap(), created.to_str().unwrap()];

        // Warned about once for two programs profiled together
        let once = shlex::try_join(cmd).unwrap();
        Command::new(shh_bin())
            .args(["run", "-p"])
            .arg(dir.path().join("profile"))
            .args(["--", "sh", "-c", &format!("{once} && {once}")])
            .env("RUST_LOG", "warn")
            .assert()
            .success()
            .stdout("syscalls\nsyscalls\n")
            .stderr(predicate::str::contains("Denied syscall io_uring_setup").count(1));

        for sd_opts in generate_options(&cmd, &shh_run_opts(false)) {
            systemd_run(&cmd, &sd_opts, false).stdout("syscalls\n");
        }
    }

    #[test]
    fn systemd_run_fanotify_mount_mark() {
        // Watch the mount of a file in /var/lib written outside the service, seen only through the host's
        // mounts
        let file = tempfile::NamedTempFile::new_in("/var/lib").unwrap();
        let path = file.path().to_owned();
        // Stops once the file is removed
        thread::spawn(move || {
            while let Ok(mut f) = fs::OpenOptions::new().append(true).open(&path) {
                f.write_all(b"x").unwrap();
                thread::sleep(WRITE_INTERVAL);
            }
        });
        profile_and_run(&path_syscall_cmd("fanotify_mark-mount", file.path()), false);
    }

    #[test]
    fn systemd_run_bind_port_in_use() {
        // Bind a port held during profiling and the run, which the service must see in use
        let script = "
import errno, socket, sys

try:
    socket.socket().bind(('127.0.0.1', int(sys.argv[1])))
except OSError as e:
    if e.errno != errno.EADDRINUSE:
        raise
else:
    sys.exit(1)
";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let cmd = ["python3", "-c", script, &port];
        profile_and_run_with_opts(&cmd, &ALL_SHH_RUN_OPTS, false);
    }

    #[test]
    fn systemd_run_cp_tmp() {
        // Copy a pre-existing file, a read of the source and a creation, both directly in /tmp
        let src = tempfile::NamedTempFile::new_in("/tmp").unwrap();
        let dst = src.path().with_extension("dst");
        let cmd = ["cp", src.path().to_str().unwrap(), dst.to_str().unwrap()];
        profile_and_run_creating_paths(&cmd, &[&dst]);
    }

    #[test]
    fn systemd_run_tmp_file_across_commands() {
        // Create a file directly in /tmp in an `ExecStartPre=` command, and read it in the main command
        let existing = tempfile::NamedTempFile::new_in("/tmp").unwrap();
        let file = existing.path().with_extension("new");
        let file = file.to_str().unwrap();
        for (pre_script, script, shh_opts_sets, private_tmp) in [
            (
                format!("echo y > {file}"),
                format!("cat {file}"),
                ALL_SHH_RUN_OPTS.clone(),
                true,
            ),
            // The read of an existing entry makes InaccessiblePaths try an empty /tmp
            (
                format!(
                    "cat {existing} > /dev/null && echo y > {file}",
                    existing = existing.path().to_str().unwrap()
                ),
                format!("cat {file}"),
                vec![vec!["-w", "--systemd-options", "InaccessiblePaths"]],
                false,
            ),
            // The append creates the file only on a mount without it
            (
                format!("echo y > {file}"),
                format!("echo z >> {file} && grep -q y {file}"),
                ALL_SHH_RUN_OPTS.clone(),
                true,
            ),
        ] {
            let pre_cmd = ["/bin/sh", "-c", &pre_script];
            let cmd = ["/bin/sh", "-c", &script];
            let all_sd_opts =
                generate_service_options(Path::new("."), &[&pre_cmd, &cmd], &[], &shh_opts_sets);
            fs::remove_file(file).unwrap();
            for mut sd_opts in all_sd_opts {
                // The commands share the /tmp of PrivateTmp=true
                assert_eq!(sd_opts.contains(&"PrivateTmp=true".to_owned()), private_tmp);
                sd_opts.push(format!(r#"ExecStartPre=/bin/sh -c "{pre_script}""#));
                let _ = systemd_run(&cmd, &sd_opts, false);
                // The private /tmp of the service is gone with it
                if !private_tmp {
                    fs::remove_file(file).unwrap();
                }
            }
        }
    }

    #[test]
    fn systemd_run_unsandboxed_command() {
        // An `ExecStartPre=+` command opens a device, writes a state file, and creates in /tmp the file the main
        // command reads
        let existing = tempfile::NamedTempFile::new_in("/tmp").unwrap();
        let file = existing.path().with_extension("new");
        let file = file.to_str().unwrap();
        let state_file = tempfile::NamedTempFile::new_in("/var/lib").unwrap();
        let pre_script = format!(
            ": < /dev/kmsg && echo x > {state_file} && echo y > {file}",
            state_file = state_file.path().to_str().unwrap()
        );
        let script = format!("cat {file}");
        let pre_cmd = ["/bin/sh", "-c", &pre_script];
        let cmd = ["/bin/sh", "-c", &script];
        let all_sd_opts =
            generate_service_options(Path::new("."), &[&pre_cmd, &cmd], &[0], &ALL_SHH_RUN_OPTS);
        fs::remove_file(file).unwrap();
        for mut sd_opts in all_sd_opts {
            // Its device rules and the private /tmp of the other commands reach the unsandboxed command, a read-only
            // mount and the kernel log protection do not
            assert!(!sd_opts.iter().any(|o| o.starts_with("PrivateDevices=")));
            assert!(!sd_opts.iter().any(|o| o.starts_with("PrivateTmp=")));
            assert!(sd_opts.contains(&"ProtectSystem=strict".to_owned()));
            assert!(sd_opts.contains(&"ProtectKernelLogs=true".to_owned()));
            sd_opts.push(format!(r#"ExecStartPre=+/bin/sh -c "{pre_script}""#));
            let _ = systemd_run(&cmd, &sd_opts, false);
            fs::remove_file(file).unwrap();
        }
    }

    #[test]
    fn systemd_run_stop_command() {
        // An `ExecStop=` command writes a state file
        let state_file = tempfile::NamedTempFile::new_in("/var/lib").unwrap();
        let stop_script = format!("echo x > {}", state_file.path().to_str().unwrap());
        let cmd = ["true"];
        let stop_cmd = ["/bin/sh", "-c", &stop_script];
        for mut sd_opts in
            generate_service_options(Path::new("."), &[&cmd, &stop_cmd], &[], &ALL_SHH_RUN_OPTS)
        {
            sd_opts.push(format!(r#"ExecStop=/bin/sh -c "{stop_script}""#));
            fs::write(&state_file, "").unwrap();
            let _ = systemd_run(&cmd, &sd_opts, false);
            assert_eq!(fs::read_to_string(&state_file).unwrap(), "x\n");
        }
    }

    #[test]
    fn systemd_run_file_created_by_post_command() {
        // Create a file in an `ExecStartPost=` command, directly in /tmp or in a pre-existing directory of it, while
        // the main command waits for it, then reads or writes it
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let mut read_opts = ALL_SHH_RUN_OPTS.clone();
        // Without the `ReadWritePaths=` of ReadOnlyPaths, which hides the mounts of InaccessiblePaths directly in /tmp
        read_opts.push(vec!["-w", "--systemd-options", "InaccessiblePaths"]);
        for file in [
            format!("/tmp/shh-test-{}", rand::random::<u16>()),
            dir.path().join("new").to_str().unwrap().to_owned(),
        ] {
            for (use_script, shh_opts_sets) in [
                (format!("cat {file}"), read_opts.as_slice()),
                (
                    format!("echo z | dd of={file} conv=nocreat,notrunc status=none"),
                    ALL_SHH_RUN_OPTS.as_slice(),
                ),
            ] {
                // Sleep once before the loop, which the profile skips since the file exists then
                let script = format!(
                    "set -e; sleep 0.1; until [ -e {file} ]; do sleep 0.1; done; {use_script}"
                );
                let cmd = ["timeout", "5", "/bin/sh", "-c", &script];
                let post_script = format!("echo y > {file}");
                let post_cmd = ["/bin/sh", "-c", &post_script];
                // The main command is profiled alone, on the file the post command creates when they run together
                fs::write(&file, "").unwrap();
                let all_sd_opts = generate_service_options(
                    Path::new("."),
                    &[&cmd, &post_cmd],
                    &[],
                    shh_opts_sets,
                );
                fs::remove_file(&file).unwrap();
                for mut sd_opts in all_sd_opts {
                    sd_opts.push(format!(r#"ExecStartPost=/bin/sh -c "{post_script}""#));
                    let _ = systemd_run(&cmd, &sd_opts, false);
                    fs::remove_file(&file).unwrap();
                }
            }
        }
    }

    #[test]
    fn systemd_run_exec_created_by_post_command() {
        // Create a program in an `ExecStartPost=` command while the main command waits for it, then executes it
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let file = dir.path().join("t");
        let file_path = file.to_str().unwrap();
        // Sleep once before the loop, which the profile skips since the file exists then
        let script = format!("sleep 0.1; until {file_path} 2>/dev/null; do sleep 0.1; done");
        let cmd = ["timeout", "5", "/bin/sh", "-c", &script];
        // The redirection records a creation of the file even when it exists
        let post_script = format!("cat /bin/true > {file_path} && chmod +x {file_path}");
        let post_cmd = ["/bin/sh", "-c", &post_script];
        let shh_opts_sets = shh_run_opts_no_exec_paths();
        // The main command is profiled alone, on the file the post command creates when they run together
        fs::copy("/bin/true", &file).unwrap();
        let all_sd_opts =
            generate_service_options(Path::new("."), &[&cmd, &post_cmd], &[], &shh_opts_sets);
        fs::remove_file(&file).unwrap();
        for mut sd_opts in all_sd_opts {
            sd_opts.push(format!(r#"ExecStartPost=/bin/sh -c "{post_script}""#));
            let _ = systemd_run(&cmd, &sd_opts, false);
            fs::remove_file(&file).unwrap();
        }
    }

    #[test]
    fn systemd_run_exec_set_by_unsandboxed_post_command() {
        // Create a program, or replace one failing, in an `ExecStartPost=+` command while the main command waits for
        // it, then executes it
        let dir = tempfile::tempdir_in("/var/lib").unwrap();
        let file = dir.path().join("t");
        let file_path = file.to_str().unwrap();
        // Sleep once before the loop, which the profile skips since the file exists then
        let script = format!("sleep 0.1; until {file_path} 2>/dev/null; do sleep 0.1; done");
        let cmd = ["timeout", "5", "/bin/sh", "-c", &script];
        let shh_opts_sets = shh_run_opts_no_exec_paths();
        // Each post command with the program only it executes, and the file it finds at start, absent for `None`
        for (post_script, post_program, initial_file) in [
            (
                format!("cat /bin/true > {file_path} && chmod +x {file_path}"),
                "chmod",
                None,
            ),
            (
                format!("rm {file_path} && cp /bin/true {file_path}"),
                "cp",
                Some("/bin/false"),
            ),
        ] {
            let post_cmd = ["/bin/sh", "-c", &post_script];
            // The main command is profiled alone, on the program the post command sets up when they run together
            fs::copy("/bin/true", &file).unwrap();
            let all_sd_opts =
                generate_service_options(Path::new("."), &[&cmd, &post_cmd], &[1], &shh_opts_sets);
            for (shh_opts, mut sd_opts) in iter::zip(&shh_opts_sets, all_sd_opts) {
                match initial_file {
                    Some(src) => {
                        fs::copy(src, &file).unwrap();
                    }
                    None => fs::remove_file(&file).unwrap(),
                }
                let mut exec_paths = sd_opts
                    .iter()
                    .filter_map(|o| o.strip_prefix("ExecPaths="))
                    .flat_map(|v| v.split(' '));
                // Without path merging, the exception is the directory of the program the post command sets up
                if shh_opts.contains(&"NoExecPaths") {
                    assert!(sd_opts.iter().any(|o| o == "NoExecPaths=-/"));
                    let entry = format!("-{dir}", dir = dir.path().display());
                    assert!(exec_paths.clone().any(|p| p == entry));
                }
                // The programs of the unsandboxed post command need no exception
                assert!(
                    !exec_paths.any(|p| Path::new(p).file_name() == Some(OsStr::new(post_program)))
                );
                sd_opts.push(format!(r#"ExecStartPost=+/bin/sh -c "{post_script}""#));
                let _ = systemd_run(&cmd, &sd_opts, false);
            }
        }
    }

    #[test]
    fn systemd_run_remove_from_absent_dir_then_create() {
        // Remove an entry of an absent directory directly in /tmp, failing on the directory, then create it
        let dir = format!("/tmp/shh-test-{}", rand::random::<u16>());
        let script = "
import os, sys

try:
    os.unlink(os.path.join(sys.argv[1], 'entry'))
except FileNotFoundError:
    pass
os.mkdir(sys.argv[1])
";
        let cmd = ["python3", "-c", script, &dir];
        profile_and_run_creating_paths(&cmd, &[&dir]);
    }

    #[test]
    fn systemd_run_write_tmp_dirs() {
        // Create a file in each of several pre-existing directories directly in /tmp, /tmp itself is not written
        let dirs: Vec<_> = iter::repeat_with(|| tempfile::tempdir_in("/tmp").unwrap())
            .take(6)
            .collect();
        let mut cmd = vec![
            "sh",
            "-c",
            r#"for d in "$@"; do echo x > "$d/f" || exit 1; done"#,
            "sh",
        ];
        cmd.extend(dirs.iter().map(|d| d.path().to_str().unwrap()));
        let files: Vec<_> = dirs.iter().map(|d| d.path().join("f")).collect();
        profile_and_run_creating_paths(&cmd, &files);
    }

    #[test]
    fn systemd_run_write_listed_dir_subdirs() {
        // List a directory, then create a file in each of its pre-existing subdirectories; there are more of
        // them than the largest merge threshold of `all_shh_run_opts`, so that merging the writable exceptions
        // would put them onto the read-only directory
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let files: Vec<_> = (0..101)
            .map(|i| {
                let subdir = dir.path().join(i.to_string());
                fs::create_dir(&subdir).unwrap();
                subdir.join("f")
            })
            .collect();
        let cmd = [
            "sh",
            "-c",
            r#"ls "$1" > /dev/null && for d in "$1"/*; do echo x > "$d/f" || exit 1; done"#,
            "sh",
            dir.path().to_str().unwrap(),
        ];
        profile_and_run_creating_paths(&cmd, &files);
    }

    #[test]
    fn systemd_run_timerfd_alarm() {
        // Create a timerfd on clock 8, CLOCK_REALTIME_ALARM, which Python's time module lacks; a user service
        // lacks the capability it needs
        let cmd = [
            "python3",
            "-c",
            "import ctypes, sys; sys.exit(ctypes.CDLL(None).timerfd_create(8, 0) < 0)",
        ];
        profile_and_run(&cmd, false);
    }

    #[test]
    fn systemd_run_rtc_set_time() {
        // Set the hardware clock to the time it holds, which needs CAP_SYS_TIME; a user service lacks it
        let script = "
import fcntl, os

# Requests of <linux/rtc.h> in the generic ioctl encoding, on a 36-byte struct rtc_time
RTC_RD_TIME = 0x80247009
RTC_SET_TIME = 0x4024700a

fd = os.open('/dev/rtc0', os.O_RDONLY)
fcntl.ioctl(fd, RTC_SET_TIME, fcntl.ioctl(fd, RTC_RD_TIME, bytes(36)))
";
        profile_and_run(&["python3", "-c", script], false);
    }

    #[test]
    fn systemd_run_timens_offsets() {
        // Set the clock offsets of a new time namespace, which needs CAP_SYS_TIME; creating the namespace needs
        // CAP_SYS_ADMIN, which a user service lacks
        profile_and_run(&["unshare", "--time", "--boottime", "100", "true"], false);
    }

    #[test]
    fn systemd_run_clock_file_attributes() {
        // Change the times of a clock control file, which unlike writing it needs no CAP_SYS_TIME
        let cmd = [
            "python3",
            "-c",
            "import os; os.utime('/proc/self/timens_offsets')",
        ];
        profile_and_run_requiring(&cmd, "ProtectClock=true");
    }

    #[test]
    fn systemd_run_capability_files_without_write() {
        // Open a clock control or wake lock file read-only through a walk staying on one mount, or fail to create
        // one, none of which needs the capability its writes need
        let check_open = |dir: &str, file: &str, cap: &str| {
            profile_and_run_dropping(
                &[
                    "python3",
                    "-c",
                    OPENAT2_RESOLVE_SCRIPT,
                    "RESOLVE_NO_XDEV",
                    dir,
                    file,
                ],
                &[cap],
            );
        };
        check_open("/proc/self", "timens_offsets", "CAP_SYS_TIME");
        profile_and_run_dropping(
            &[
                "python3",
                "-c",
                CREATE_ENTRY_SCRIPT,
                "mkdir",
                "/proc/1/timens_offsets",
                "",
                "free",
            ],
            &["CAP_SYS_TIME"],
        );
        if fs::exists("/sys/power/wake_lock").unwrap() {
            check_open("/sys/power", "wake_lock", "CAP_BLOCK_SUSPEND");
        } else {
            eprintln!("Kernel built without CONFIG_PM_WAKELOCKS, skipping wake lock case");
        }
    }

    #[test]
    fn systemd_run_timer_cpu_clock() {
        // Create a timer on the CPU clock of the thread, a dynamic clock
        let script = "
import ctypes, threading, time

libc = ctypes.CDLL(None, use_errno=True)
clock = time.pthread_getcpuclockid(threading.get_ident())
if libc.timer_create(clock, None, ctypes.byref(ctypes.c_void_p())) != 0:
    raise OSError(ctypes.get_errno(), 'timer_create')
";
        profile_and_run(&["python3", "-c", script], false);
    }

    #[test]
    fn systemd_run_shmat_exec() {
        // A C program, since Python's ctypes maps writable and executable memory on import
        let bin_dir = tempfile::tempdir_in("/var/lib").unwrap();
        let bin = bin_dir.path().join("shmat_exec");
        compile_c(SHMAT_EXEC_SRC, &[], &bin);
        profile_and_run(&[bin.to_str().unwrap()], false);
    }

    #[test]
    fn systemd_run_shmget_hugetlb() {
        // A system service only, since the test user has no CAP_IPC_LOCK
        profile_and_run(&["python3", "-c", SHMGET_HUGETLB_SCRIPT], false);
    }

    #[test]
    fn systemd_run_signal_other_user() {
        // Send SIGCONT to a process of the test user, in another session, through each signal sending syscall,
        // which needs CAP_KILL in a system service; a user service runs as the test user
        let pid = oldest_test_user_pid();
        for syscall in [
            "kill",
            "tkill",
            "tgkill",
            "rt_sigqueueinfo",
            "rt_tgsigqueueinfo",
            "pidfd_send_signal",
        ] {
            profile_and_run(&["python3", "-c", SIGNAL_SCRIPT, syscall, &pid], false);
        }
    }

    #[test]
    fn systemd_run_sigcont_same_session() {
        // Send SIGCONT to a child of the test user, which needs no CAP_KILL from the same session
        let cmd = [
            "python3",
            "-c",
            "import os, signal, subprocess, sys
child = subprocess.Popen(('sleep', '1'), user=sys.argv[1])
os.kill(child.pid, signal.SIGCONT)
child.wait()",
            &env::var("TEST_USER").unwrap(),
        ];
        profile_and_run_dropping(&cmd, &["CAP_KILL"]);
    }

    #[test]
    fn systemd_run_ioctl_drops_caps() {
        // Query the number of bytes buffered in a pipe with an unprivileged ioctl
        let cmd = [
            "python3",
            "-c",
            "import fcntl, os, termios
r, _ = os.pipe()
fcntl.ioctl(r, termios.FIONREAD, bytes(4))",
        ];
        profile_and_run_dropping(&cmd, &["CAP_KILL", "CAP_SYS_TTY_CONFIG"]);
    }

    #[test]
    fn systemd_run_kiocsound() {
        // Stop the console speaker, which needs CAP_SYS_TTY_CONFIG from outside the console's session; a user
        // service lacks it
        let script = "
import fcntl, os

# Request of <linux/kd.h>
KIOCSOUND = 0x4b2f

fd = os.open('/dev/tty0', os.O_RDWR | os.O_NOCTTY)
fcntl.ioctl(fd, KIOCSOUND, 0)
";
        profile_and_run(&["python3", "-c", script], false);
    }

    #[test]
    fn systemd_run_kdsigaccept() {
        // Register for a signal on console keyboard requests, which needs CAP_KILL, and CAP_SYS_TTY_CONFIG from
        // outside the console's session; a user service lacks both
        let script = "
import fcntl, os, signal

# Request of <linux/kd.h>
KDSIGACCEPT = 0x4b4e

fd = os.open('/dev/tty0', os.O_RDWR | os.O_NOCTTY)
fcntl.ioctl(fd, KDSIGACCEPT, signal.SIGUSR1)
";
        profile_and_run(&["python3", "-c", script], false);
    }

    #[test]
    fn systemd_run_perf_sigtrap_other_user() {
        // Open a disabled perf event set to send SIGTRAP to a process of the test user, which needs CAP_KILL or
        // CAP_SYS_PTRACE in a system service; a user service runs as the test user
        let script = "
import ctypes, os, struct, sys

# Values from <linux/perf_event.h> and x86_64 <sys/syscall.h>
PERF_TYPE_SOFTWARE = 1
PERF_COUNT_SW_DUMMY = 9
PERF_ATTR_SIZE_VER7 = 128
# Bits of the flags field of struct perf_event_attr, at offset 40
DISABLED, REMOVE_ON_EXEC, SIGTRAP = 1 << 0, 1 << 36, 1 << 37
SYS_perf_event_open = 298

attr = ctypes.create_string_buffer(PERF_ATTR_SIZE_VER7)
struct.pack_into('<IIQ', attr, 0, PERF_TYPE_SOFTWARE, PERF_ATTR_SIZE_VER7, PERF_COUNT_SW_DUMMY)
struct.pack_into('<Q', attr, 40, DISABLED | REMOVE_ON_EXEC | SIGTRAP)
libc = ctypes.CDLL(None, use_errno=True)
if libc.syscall(SYS_perf_event_open, attr, int(sys.argv[1]), -1, -1, 0) < 0:
    err = ctypes.get_errno()
    raise OSError(err, os.strerror(err), 'perf_event_open')
";
        profile_and_run(&["python3", "-c", script, &oldest_test_user_pid()], false);
    }

    #[test]
    fn systemd_run_path_dirs_unused() {
        // Profile under the default search path of the service manager, then let the manager look the command up
        // there, through directories the program never uses
        const SEARCH_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin";
        let cmd = ["true"];
        let output = Command::new(shh_bin())
            .env("PATH", SEARCH_PATH)
            .args(["run", "-w", "--merge-paths-threshold", "100", "--"])
            .args(cmd)
            .unwrap();
        let mut sd_opts = suggested_options(&output.stdout);
        let bind_ro_paths: Vec<_> = sd_opts
            .iter()
            .find_map(|o| o.strip_prefix("BindReadOnlyPaths="))
            .unwrap()
            .split(' ')
            .collect();
        for path in ["-/usr/local/sbin", "-/usr/local/bin", "-/usr/sbin"] {
            assert!(!bind_ro_paths.contains(&path));
        }
        sd_opts.push(format!(
            "ExecSearchPath={paths}",
            paths = SEARCH_PATH.replace(':', " ")
        ));
        systemd_run(&cmd, &sd_opts, false);
        // The options are those of a system service
        if !apparmor_restricts_user_namespaces() {
            systemd_run(&cmd, &sd_opts, true);
        }
    }

    #[test]
    fn systemd_run_set_id_helper() {
        // Programs gaining privileges from a set-group-ID bit and a file capability, effective or not, in a service of
        // the test user, profiled while strace holds the capabilities it needs and the program does not
        let user = env::var("TEST_USER").unwrap();
        let dir = shared_tempdir();
        let secret = dir.path().join("secret");
        fs::write(&secret, "secret").unwrap();
        fs::set_permissions(&secret, Permissions::from_mode(0o600)).unwrap();
        let cat = dir.path().join("cat");
        fs::copy("/usr/bin/cat", &cat).unwrap();
        Command::new("setcap")
            .arg("cap_dac_read_search+ep")
            .arg(&cat)
            .unwrap();
        let permitted = dir.path().join("true");
        fs::copy("/usr/bin/true", &permitted).unwrap();
        Command::new("setcap")
            .arg("cap_mknod+p")
            .arg(&permitted)
            .unwrap();
        let caps = dir.path().join("caps");
        let caps_cmd = format!(
            "grep ^CapPrm: /proc/self/status > {}",
            caps.to_str().unwrap()
        );
        for (cmd, set_id) in [
            (vec!["/usr/sbin/unix_chkpwd", &user, "chkexpiry"], true),
            (vec![cat.to_str().unwrap(), secret.to_str().unwrap()], true),
            (vec![permitted.to_str().unwrap()], true),
            (vec!["sh", "-c", &caps_cmd], false),
        ] {
            let all_sd_opts = generate_test_user_options(
                dir.path(),
                &cmd,
                &[],
                &[TRACER_CAPS_PROPERTY],
                &DROP_TRACER_CAPS_ARGS,
            );
            if !set_id {
                assert_eq!(
                    fs::read_to_string(&caps).unwrap(),
                    "CapPrm:\t0000000000000000\n"
                );
            }
            for (shh_opts, sd_opts) in iter::zip(ALL_SHH_RUN_OPTS.iter(), all_sd_opts) {
                if set_id && !shh_opts.contains(&"generic") {
                    assert!(sd_opts.iter().any(|o| o == "PrivateDevices=true"));
                    assert!(!sd_opts.iter().any(|o| o.contains("@privileged:EPERM")));
                }
                systemd_run(&cmd, &sd_opts, false);
            }
        }
    }

    #[test]
    fn systemd_run_set_id_helper_descriptor_paths() {
        // A set-user-ID program deleting an entry through a directory descriptor, in a service of the test user working
        // elsewhere, profiled while strace holds the capabilities it needs and the program does not
        let dir = shared_tempdir();
        let find = dir.path().join("find");
        fs::copy("/usr/bin/find", &find).unwrap();
        fs::set_permissions(&find, Permissions::from_mode(0o4755)).unwrap();
        let tree = tempfile::tempdir_in("/var/lib").unwrap();
        let entry = tree.path().join("entry");
        fs::write(&entry, "").unwrap();
        let cmd = [
            find.to_str().unwrap(),
            tree.path().to_str().unwrap(),
            "-mindepth",
            "1",
            "-delete",
        ];
        let working_dir = format!("WorkingDirectory={}", dir.path().to_str().unwrap());
        for sd_opts in generate_test_user_options(
            dir.path(),
            &cmd,
            &[&working_dir],
            &[TRACER_CAPS_PROPERTY],
            &DROP_TRACER_CAPS_ARGS,
        ) {
            fs::write(&entry, "").unwrap();
            systemd_run(&cmd, &sd_opts, false);
            assert!(!entry.exists());
        }
    }

    #[test]
    fn systemd_run_set_id_helper_bounding_set() {
        // A set-group-ID program in a service of the test user whose bounding set lacks the capabilities strace needs,
        // profiled with the bounding set extended as `shh service start-profile` does
        let user = env::var("TEST_USER").unwrap();
        let dir = shared_tempdir();
        let cmd = ["/usr/sbin/unix_chkpwd", &user, "chkexpiry"];
        let all_sd_opts = generate_test_user_options(
            dir.path(),
            &cmd,
            &["CapabilityBoundingSet=~CAP_SYS_PTRACE CAP_DAC_READ_SEARCH"],
            &[
                "CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH",
                TRACER_CAPS_PROPERTY,
            ],
            &DROP_TRACER_CAPS_ARGS,
        );
        for (shh_opts, sd_opts) in iter::zip(ALL_SHH_RUN_OPTS.iter(), all_sd_opts) {
            if !shh_opts.contains(&"generic") {
                assert!(sd_opts.iter().any(|o| o == "PrivateDevices=true"));
            }
            systemd_run(&cmd, &sd_opts, false);
        }
    }

    #[test]
    fn systemd_run_launcher_syscall_filter() {
        // A service of the test user whose syscall filter denies `capset`, profiled with the filter relaxed as
        // `shh service start-profile` does
        let dir = shared_tempdir();
        let cmd = ["true"];
        for sd_opts in generate_test_user_options(
            dir.path(),
            &cmd,
            &["SystemCallFilter=~@privileged"],
            &[PROFILING_SYSCALL_FILTER_PROPERTY, TRACER_CAPS_PROPERTY],
            &DROP_TRACER_CAPS_ARGS,
        ) {
            systemd_run(&cmd, &sd_opts, false);
        }
    }

    #[test]
    fn systemd_run_reload_signal() {
        // A unit whose reload command signals its main process, stopped by the service manager, each signal reaching
        // the profiled command once, and whose syscall filter denies the calls relaying them, relaxed as
        // `shh service start-profile` does
        const UNIT: &str = "shh-test-reload-signal";
        let dir = tempfile::tempdir().unwrap();
        let (log, profile) = start_profiled_unit(
            UNIT,
            &shh_bin(),
            &[
                "ExecReload=/bin/kill -HUP $MAINPID",
                "SystemCallFilter=~signalfd4 waitid",
                PROFILING_SYSCALL_FILTER_PROPERTY,
            ],
            &[],
            &["python3", "-c", LOG_SIGNALS_SCRIPT],
            dir.path(),
        );
        check_reload_and_stop(UNIT, &log, &profile);
    }

    #[test]
    fn systemd_run_forking_main_process() {
        // A forking unit whose PID file names its main process
        let dir = tempfile::tempdir().unwrap();
        let pid_file = format!("PIDFile={}", dir.path().join("pid").to_str().unwrap());
        check_forking_main_process(
            "shh-test-forking",
            &shh_bin(),
            dir.path(),
            &[&pid_file],
            &["--forking"],
        );
    }

    #[test]
    fn systemd_run_forking_guessed_main_process() {
        // A forking unit whose main process the service manager guesses, and whose control group tree is read-only
        let dir = tempfile::tempdir().unwrap();
        let bin = shh_bin();
        check_forking_main_process(
            "shh-test-forking-guess",
            &bin,
            dir.path(),
            &[
                "ProtectControlGroups=yes",
                "Delegate=",
                &format!("ExecStartPost=+{bin} move-profiling-processes"),
            ],
            &["--forking"],
        );
    }

    #[test]
    fn systemd_run_forking_guessed_main_process_test_user() {
        // A forking unit of the test user whose main process the service manager guesses
        let dir = shared_tempdir();
        let bin = dir.path().join("shh");
        fs::copy(shh_bin(), &bin).unwrap();
        let bin = bin.to_str().unwrap();
        let user = format!("User={}", env::var("TEST_USER").unwrap());
        check_forking_main_process(
            "shh-test-forking-guess-user",
            bin,
            dir.path(),
            &[
                &user,
                "Delegate=",
                &format!("ExecStartPost=+{bin} move-profiling-processes"),
                TRACER_CAPS_PROPERTY,
            ],
            &[&["--forking"], DROP_TRACER_CAPS_ARGS.as_slice()].concat(),
        );
    }

    #[test]
    fn systemd_run_stop_signal() {
        // A unit whose stop command signals its main process, then waits for its exit
        const UNIT: &str = "shh-test-stop-signal";
        let dir = tempfile::tempdir().unwrap();
        let (log, profile) = start_profiled_unit(
            UNIT,
            &shh_bin(),
            &[r#"ExecStop=/bin/sh -c "kill -QUIT $MAINPID; tail --pid=$MAINPID -f /dev/null""#],
            &[],
            &["python3", "-c", LOG_SIGNALS_SCRIPT],
            dir.path(),
        );
        check_stop(UNIT, &log, &profile, "ready\nSIGQUIT\ndone\n");
    }

    #[test]
    fn systemd_run_stop_signal_result() {
        // A unit whose command dies of the stop signal, which the service manager reads as a clean exit, and whose
        // syscall filter denies the call ending `shh run` the same way, relaxed as `shh service start-profile` does
        const UNIT: &str = "shh-test-stop-signal-result";
        let dir = tempfile::tempdir().unwrap();
        let result = dir.path().join("result").to_str().unwrap().to_owned();
        start_profiled_unit(
            UNIT,
            &shh_bin(),
            &[
                "SystemCallFilter=~tgkill",
                PROFILING_SYSCALL_FILTER_PROPERTY,
                &format!(
                    r#"ExecStopPost=/bin/sh -c "echo $$SERVICE_RESULT $$EXIT_CODE $$EXIT_STATUS > {result}""#
                ),
            ],
            &[],
            &["sh", "-c", r#"echo ready > "$0"; exec sleep infinity"#],
            dir.path(),
        );
        Command::new("systemctl").args(["stop", UNIT]).unwrap();
        assert_eq!(
            fs::read_to_string(&result).unwrap(),
            "success killed TERM\n"
        );
    }

    #[test]
    fn systemd_run_stop_sub_cgroup() {
        // A unit with delegation whose command leaves a process slow to stop in a sub-control-group, and whose syscall
        // filter denies listing them, relaxed as `shh service start-profile` does
        const UNIT: &str = "shh-test-stop-sub-cgroup";
        let dir = tempfile::tempdir().unwrap();
        let script = format!(
            "set -e\n\
             IFS=: read -r _ _ cgroup < /proc/self/cgroup\n\
             payload=\"/sys/fs/cgroup$cgroup/payload\"\n\
             mkdir \"$payload\"\n\
             echo 0 > \"$payload/cgroup.procs\"\n\
             {SLOW_STOP_SCRIPT}"
        );
        let (log, profile) = start_profiled_unit(
            UNIT,
            &shh_bin(),
            &[
                "Delegate=yes",
                "SystemCallFilter=~getdents64",
                PROFILING_SYSCALL_FILTER_PROPERTY,
            ],
            &[],
            &["sh", "-c", r#"sh -c "$0" "$1" & wait"#, &script],
            dir.path(),
        );
        check_stop(UNIT, &log, &profile, "ready\ndone\n");
    }

    #[test]
    fn systemd_run_forking_slow_stop() {
        // A forking unit whose daemon, outside the process group of the command, is slow to stop
        const UNIT: &str = "shh-test-forking-slow-stop";
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid").to_str().unwrap().to_owned();
        let script =
            format!(r#"setsid sh -c "$0" "$1" </dev/null >/dev/null 2>&1 & echo $! > {pid_file}"#);
        let (log, profile) = start_profiled_unit(
            UNIT,
            &shh_bin(),
            &["Type=forking", &format!("PIDFile={pid_file}")],
            &["--forking"],
            &["sh", "-c", &script, SLOW_STOP_SCRIPT],
            dir.path(),
        );
        check_stop(UNIT, &log, &profile, "ready\ndone\n");
    }

    #[test]
    fn systemd_run_stop_command_left_process() {
        // A unit whose stop command signals its main process, which leaves a process slow to stop
        // Its signal differs from the one of the service manager, as two equal pending signals merge into one
        const UNIT: &str = "shh-test-stop-command-left";
        let dir = tempfile::tempdir().unwrap();
        let (log, profile) = start_profiled_unit(
            UNIT,
            &shh_bin(),
            &["ExecStop=/bin/kill -INT $MAINPID"],
            &[],
            &["sh", "-c", r#"sh -c "$0" "$1" & wait"#, SLOW_STOP_SCRIPT],
            dir.path(),
        );
        check_stop(UNIT, &log, &profile, "ready\ndone\n");
    }

    #[test]
    fn systemd_run_stop_timeout() {
        // A unit whose command ignores the stop signal
        let dir = tempfile::tempdir().unwrap();
        let script = r#"trap "" TERM; echo ready > "$0"; while true; do sleep 0.1; done"#;
        check_stop_timeout(
            "shh-test-stop-timeout",
            &[],
            &[],
            &["sh", "-c", script],
            dir.path(),
        );
    }

    #[test]
    fn systemd_run_forking_stop_timeout_left_process() {
        // A forking unit whose daemon exits on one of its stop signals, and leaves a process ignoring them
        let dir = tempfile::tempdir().unwrap();
        let [pid_file, left_pid_file] =
            ["pid", "left-pid"].map(|name| dir.path().join(name).to_str().unwrap().to_owned());
        let script = format!(
            r#"exec </dev/null >/dev/null 2>&1
trap "" HUP INT
setsid sh -c 'while true; do sleep 0.1; done' &
echo $! > {left_pid_file}
trap - HUP INT
setsid sh -c 'echo ready > "$0"; exec sleep infinity' "$0" &
echo $! > {pid_file}"#
        );
        check_stop_timeout(
            "shh-test-forking-stop-timeout",
            &[
                "Type=forking",
                &format!("PIDFile={pid_file}"),
                "KillSignal=SIGINT",
                "SendSIGHUP=yes",
            ],
            &["--forking"],
            &["sh", "-c", &script],
            dir.path(),
        );
        let left_pid = fs::read_to_string(&left_pid_file).unwrap();
        assert!(!fs::exists(Path::new("/proc").join(left_pid.trim_end())).unwrap());
    }

    #[test]
    fn systemd_run_file_capabilities_unreadable() {
        // A service of the test user whose syscall filter prevents checking whether its executables grant file
        // capabilities, profiled while strace holds the capabilities it needs
        let dir = shared_tempdir();
        let cmd = ["true"];
        let all_sd_opts = generate_test_user_options(
            dir.path(),
            &cmd,
            &["SystemCallFilter=~getxattr:EPERM"],
            &[TRACER_CAPS_PROPERTY],
            &DROP_TRACER_CAPS_ARGS,
        );
        for (shh_opts, sd_opts) in iter::zip(ALL_SHH_RUN_OPTS.iter(), all_sd_opts) {
            if !shh_opts.contains(&"generic") {
                assert!(!sd_opts.iter().any(|o| o.contains("@privileged:EPERM")));
            }
            systemd_run(&cmd, &sd_opts, false);
        }
    }

    #[test]
    fn systemd_run_capset_request() {
        // Programs requesting capabilities they do not exercise, including those options other than
        // `CapabilityBoundingSet=` remove from the bounding set
        for cmd in [
            [
                "capsh",
                "--caps=cap_mknod,cap_sys_rawio,cap_sys_module,cap_syslog,cap_sys_time,cap_wake_alarm+ep",
                "--",
                "-c",
                "true",
            ]
            .as_slice(),
            &["capsh", "--inh=cap_sys_time", "--", "-c", "true"],
            &["setpriv", "--inh-caps=+all", "true"],
        ] {
            profile_and_run(cmd, false);
        }
    }

    #[test]
    fn systemd_run_file_capability_exec() {
        // Programs whose file capabilities are made effective at exec, which fails without them
        let dir = shared_tempdir();
        for cap in ["cap_net_raw", "cap_mknod"] {
            let bin = dir.path().join(cap);
            fs::copy("/usr/bin/true", &bin).unwrap();
            Command::new("setcap")
                .arg(format!("{cap}+ep"))
                .arg(&bin)
                .unwrap();
            profile_and_run(&[bin.to_str().unwrap()], false);
        }
    }

    #[test]
    fn systemd_run_ambient_capability_raise() {
        // A program raising an ambient capability the unit grants, in a service of the test user
        profile_and_run_as_test_user(
            &["capsh", "--addamb=cap_sys_time", "--", "-c", "true"],
            &["AmbientCapabilities=CAP_SYS_TIME"],
        );
    }

    #[test]
    fn systemd_run_proc_subset() {
        // A service of the test user whose `/proc` lacks `/proc/sys`
        profile_and_run_as_test_user(&["test", "!", "-e", "/proc/sys"], &["ProcSubset=pid"]);
    }

    #[test]
    fn systemd_run_set_id_helper_without_tracer_capability() {
        // A set-group-ID program in a service of the test user, profiled while strace lacks CAP_SYS_PTRACE
        let user = env::var("TEST_USER").unwrap();
        let dir = shared_tempdir();
        let bin = dir.path().join("shh");
        fs::copy(shh_bin(), &bin).unwrap();
        let profile = dir.path().join("profile");
        // The message names the resolved path, and /usr/sbin is a symlink on some distributions
        let helper = fs::canonicalize("/usr/sbin/unix_chkpwd").unwrap();
        for run_args in [&[][..], &["-p", profile.to_str().unwrap()]] {
            Command::new("systemd-run")
                .args(["-P", "--wait", "-G", "-q", "-p", &format!("User={user}"), "--"])
                .arg(&bin)
                .arg("run")
                .args(run_args)
                .args(["--", "/usr/sbin/unix_chkpwd", &user, "chkexpiry"])
                .assert()
                .failure()
                .stderr(predicate::str::contains(format!(
                    "Executing {helper:?} may grant privileges, which a tracer lacking CAP_SYS_PTRACE voids"
                )));
        }
        // The profile given up is not taken for one cut by the stop timeout
        Command::new(shh_bin())
            .args(["merge-profile-data", "--"])
            .arg(&profile)
            .env("SERVICE_RESULT", "timeout")
            .assert()
            .failure()
            .stderr(predicate::str::contains(format!(
                "Profile data file {profile:?} was given up by its writer"
            )));
    }

    #[test]
    fn systemd_run_set_id_helper_user_instance() {
        // Programs gaining privileges from a set-user-ID bit, a file capability and a set-group-ID bit, in a unit of
        // the test user's manager
        let user = env::var("TEST_USER").unwrap();
        let dir = shared_tempdir();
        let secret = dir.path().join("secret");
        fs::write(&secret, "secret").unwrap();
        fs::set_permissions(&secret, Permissions::from_mode(0o600)).unwrap();
        // A multi-call binary picks its program from the file name
        let [cat_suid, cat_fcap] = ["suid", "fcap"].map(|name| {
            let bin_dir = dir.path().join(name);
            fs::create_dir(&bin_dir).unwrap();
            let cat = bin_dir.join("cat");
            fs::copy("/usr/bin/cat", &cat).unwrap();
            cat
        });
        fs::set_permissions(&cat_suid, Permissions::from_mode(0o4755)).unwrap();
        Command::new("setcap")
            .arg("cap_dac_read_search+ep")
            .arg(&cat_fcap)
            .unwrap();
        for cmd in [
            vec![cat_suid.to_str().unwrap(), secret.to_str().unwrap()],
            vec![cat_fcap.to_str().unwrap(), secret.to_str().unwrap()],
            vec!["/usr/sbin/unix_chkpwd", &user, "chkexpiry"],
        ] {
            profile_and_run(&cmd, true);
        }
    }

    #[test]
    fn systemd_run_user_namespace_join_user_instance() {
        // Join, by pidfd and by `/proc/PID/ns/user`, the user namespace of a process of another unit of the test
        // user's manager
        const HOLDER_UNIT: &str = "shh-test-userns-holder";
        // Wait for sleep to exec inside the holder's user namespace
        let pid = start_user_sleep(HOLDER_UNIT, &["-p", "PrivateUsers=true"]);
        let script =
            "import os, sys; os.setns(os.open(f'/proc/{sys.argv[1]}/ns/user', os.O_RDONLY), 0)";
        for cmd in [
            [
                "nsenter",
                "-U",
                "--preserve-credentials",
                "-t",
                &pid,
                "true",
            ]
            .as_slice(),
            &["python3", "-c", script, &pid],
        ] {
            profile_and_run(cmd, true);
        }
        user_manager_command("systemctl")
            .args(["stop", HOLDER_UNIT])
            .unwrap();
    }

    #[test]
    fn systemd_run_user_namespace_holder_gone_user_instance() {
        // In a unit of the test user's manager, join the user namespace of a process of another unit, or run a
        // set-user-ID program when that process is gone, profiled while it runs
        const HOLDER_UNIT: &str = "shh-test-userns-gone-holder";
        let dir = shared_tempdir();
        let secret = dir.path().join("secret");
        fs::write(&secret, "secret").unwrap();
        fs::set_permissions(&secret, Permissions::from_mode(0o600)).unwrap();
        // A multi-call binary picks its program from the file name
        let cat_suid = dir.path().join("cat");
        fs::copy("/usr/bin/cat", &cat_suid).unwrap();
        fs::set_permissions(&cat_suid, Permissions::from_mode(0o4755)).unwrap();
        let joined = dir.path().join("joined");
        let pid = start_user_sleep(HOLDER_UNIT, &["-p", "PrivateUsers=true"]);
        let script = format!(
            "nsenter -U --preserve-credentials -t {pid} touch {} || exec {} {}",
            joined.to_str().unwrap(),
            cat_suid.to_str().unwrap(),
            secret.to_str().unwrap()
        );
        let cmd = ["sh", "-c", &script];
        let shh_opts_sets = shh_run_opts(true);
        let all_sd_opts = generate_options(&cmd, &shh_opts_sets);
        assert!(joined.exists());
        user_manager_command("systemctl")
            .args(["stop", HOLDER_UNIT])
            .unwrap();
        for sd_opts in all_sd_opts {
            systemd_run(&cmd, &sd_opts, true).stdout("secret");
        }
    }

    #[test]
    fn systemd_run_inspect_other_process_user_instance() {
        // Read ptrace-guarded `/proc` entries of a process of another unit of the test user's manager
        const HOLDER_UNIT: &str = "shh-test-inspect-holder";
        let pid = start_user_sleep(HOLDER_UNIT, &[]);
        let exe = format!("/proc/{pid}/exe");
        let environ = format!("/proc/{pid}/environ");
        for cmd in [["readlink", exe.as_str()], ["cat", environ.as_str()]] {
            profile_and_run(&cmd, true);
        }
        user_manager_command("systemctl")
            .args(["stop", HOLDER_UNIT])
            .unwrap();
    }

    /// Tests creating entries in the root, each run alone
    // `parallel` applies to every test directly in the parent module, and would let others run during a `serial` one.
    // Tests start in name order: with a name sorting last, no thread waits for the whole run
    #[cfg(test)]
    mod writing_root {
        use super::*;

        #[test]
        #[serial(root_listing)]
        fn systemd_run_exec_created_in_root() {
            // Copy a static program directly into the root then execute the copy, without reading any symlink of the
            // root
            let dir = tempfile::tempdir_in("/var/lib").unwrap();
            let bin = dir.path().join("copy_exec");
            compile_c(COPY_EXEC_SRC, &["-static"], &bin);
            let bin = bin.to_str().unwrap();
            let copy = Path::new("/shh-test-copy-exec");
            profile_and_run_creating_paths(&[bin, bin, copy.to_str().unwrap()], &[copy]);
        }

        #[test]
        #[serial(root_listing)]
        fn systemd_run_symlinked_efi() {
            // Write to a file in /var/lib, the target of a symlinked /efi, which ProtectSystem mounts at that target
            let dir = tempfile::tempdir_in("/var/lib").unwrap();
            unix::fs::symlink(dir.path(), "/efi").unwrap();
            let path = dir.path().join("file");
            profile_and_run(&["touch", path.to_str().unwrap()], false);
            fs::remove_file("/efi").unwrap();
        }
    }
}
