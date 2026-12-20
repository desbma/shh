//! Process syscall handlers

use std::{
    any::{type_name, type_name_of_val},
    borrow::ToOwned,
    fs::{self, File},
    io::{self, BufRead as _, BufReader, Read},
    os::{fd::RawFd, unix::fs::MetadataExt as _},
    path::{Path, PathBuf},
    slice,
};

use anyhow::Context as _;
use goblin::elf;
use itertools::Itertools as _;
use nix::{
    libc::{
        ENOTSUP, PIDFD_SIGNAL_PROCESS_GROUP, S_ISGID, S_ISUID, S_IXGRP, SCHED_BATCH, SCHED_FIFO,
        SCHED_IDLE, SCHED_OTHER, SCHED_RESET_ON_FORK, SCHED_RR, c_int, pid_t, uid_t,
    },
    unistd,
};

use super::{
    ExtractArg as _, HandlerError, PathHandler, SyscallHandler,
    fd_fs::fd_path,
    fd_number, integer_arg, path_arg, pidfd_pid,
    walk::{resolve_path, traverse_path},
};
use crate::{
    strace::{
        Expression, FdMetadata, IntegerExpression, IntegerExpressionValue, NamedSymbol,
        NamespaceType, Syscall,
    },
    summarize::{ProgramState, SchedulingPolicy, action::ProgramAction},
};

/// Pidfd sentinel naming the calling thread
const PIDFD_SELF_THREAD: RawFd = -10000;

/// Pidfd sentinel naming the leader of the caller's thread group
const PIDFD_SELF_THREAD_GROUP: RawFd = -10001;

/// Scheduling policy value of `SCHED_EXT`
const SCHED_EXT: c_int = 7;

/// Scheduling policies, by name and value
const POLICIES: [(&str, c_int, SchedulingPolicy); 6] = [
    ("SCHED_OTHER", SCHED_OTHER, SchedulingPolicy::Normal),
    ("SCHED_FIFO", SCHED_FIFO, SchedulingPolicy::Fifo),
    ("SCHED_RR", SCHED_RR, SchedulingPolicy::RoundRobin),
    ("SCHED_BATCH", SCHED_BATCH, SchedulingPolicy::Batch),
    ("SCHED_IDLE", SCHED_IDLE, SchedulingPolicy::Idle),
    ("SCHED_EXT", SCHED_EXT, SchedulingPolicy::Ext),
];

/// Handler for `capset` syscall
pub(crate) struct CapsetHandler {
    pub data: usize,
}

impl SyscallHandler for CapsetHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        _state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let data = unpack_expr!(self.data.extract(sc)?, Expression::Struct(members) => members);
        let mut caps = capctl::CapSet::empty();
        for set in [
            unpack_struct_member!(data, "effective"),
            unpack_struct_member!(data, "permitted"),
            unpack_struct_member!(data, "inheritable"),
        ] {
            caps |= capability_set_caps(set)?;
        }
        actions.extend(caps.iter().map(ProgramAction::RequestCapability));
        Ok(())
    }
}

/// Handler for syscalls setting the root or working directory of their process, by argument index
pub(crate) enum ChdirHandler {
    RootPath(usize),
    WorkingFd(usize),
    WorkingPath(usize),
}

impl SyscallHandler for ChdirHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        if !sc.is_successful() {
            return Ok(());
        }
        let dirs = state.dirs.get(sc.pid);
        let dir = match *self {
            Self::RootPath(path) | Self::WorkingPath(path) => {
                resolve_path(path_arg(path.extract(sc)?)?, None, &dirs)
            }
            Self::WorkingFd(fd) => fd_path(fd.extract(sc)?),
        };
        if let Some(mut dir) = dir {
            traverse_path(&mut dir, state, sc.pid, true, actions);
            debug_assert!(dir.is_absolute());
            actions.push(ProgramAction::Read(dir.clone()));
            drop(dirs);
            let mut changed = state.dirs.get_mut(sc.pid);
            match self {
                Self::RootPath(_) => changed.root = dir,
                Self::WorkingPath(_) | Self::WorkingFd(_) => changed.cwd = dir,
            }
        }
        Ok(())
    }
}

/// Handler for `pivot_root` syscall
pub(crate) struct PivotRootHandler {
    pub new_root: PathHandler,
    pub put_old: PathHandler,
}

impl SyscallHandler for PivotRootHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let new_root = self
            .new_root
            .handle_path(sc, actions, state)?
            .filter(|_| sc.is_successful());
        if let Some(new_root) = &new_root {
            actions.push(ProgramAction::PivotRoot(new_root.to_owned()));
        }
        // Both paths resolve from the directories of before the call
        self.put_old.handle(sc, actions, state)?;
        if let Some(new_root) = new_root {
            let mut dirs = state.dirs.get_mut(sc.pid);
            // The root keeps its path, and a working directory below the new root its place below the root
            if let Ok(below) = dirs.cwd.strip_prefix(&new_root) {
                let cwd = dirs.root.join(below);
                dirs.cwd = cwd;
            }
        }
        Ok(())
    }
}

/// Handler for syscalls creating a process or thread
pub(crate) struct SpawnHandler {
    /// Index of the clone arguments, absent for fork-like syscalls
    pub clone_args: Option<usize>,
}

impl SyscallHandler for SpawnHandler {
    fn handle(
        &self,
        sc: &Syscall,
        _actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let child_pid = match &sc.ret_val {
            Some(rv) => rv.value().ok_or_else(|| err_value!(sc.ret_val, i64))?,
            None => return Ok(()),
        };
        if child_pid <= 0 {
            return Ok(());
        }
        let child_pid = TryInto::<pid_t>::try_into(child_pid)
            .map_err(|_| err_value!(child_pid, i64 => pid_t))?;

        let flags = match self.clone_args.extract(sc)? {
            Some(clone_args) => {
                let members = unpack_expr!(clone_args, Expression::Struct(members) => members);
                integer_arg(unpack_struct_member!(members, "flags"))?
            }
            // Fork-like calls set no flag
            None => &IntegerExpressionValue::Literal(0),
        };
        state
            .proc_fd
            .add_child_proc(sc.pid, child_pid, flags.is_flag_set("CLONE_FILES"));
        state
            .dirs
            .add_child_proc(sc.pid, child_pid, flags.is_flag_set("CLONE_FS"));
        let group = if flags.is_flag_set("CLONE_THREAD") {
            // The process of a handled call is traced, its thread group known
            state.thread_groups.get(&sc.pid).copied().unwrap_or(sc.pid)
        } else {
            child_pid
        };
        state.thread_groups.insert(child_pid, group);
        state.spawned = Some(child_pid);
        Ok(())
    }
}

/// Handler for unshare syscall
pub(crate) struct UnshareHandler {
    pub flags: usize,
}

impl SyscallHandler for UnshareHandler {
    fn handle(
        &self,
        sc: &Syscall,
        _actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        if !sc.is_successful() {
            return Ok(());
        }
        let flags = integer_arg(self.flags.extract(sc)?)?;
        if flags.is_flag_set("CLONE_FILES") {
            state.proc_fd.split_fd_table(sc.pid);
        }
        // Unsharing the mount or user namespace also unshares the root and working directories
        if flags.is_any_flag_set(&["CLONE_FS", "CLONE_NEWNS", "CLONE_NEWUSER"]) {
            state.dirs.split(sc.pid);
        }
        Ok(())
    }
}

/// Handler for setns syscall
pub(crate) struct SetnsHandler {
    pub fd: usize,
    pub nstype: usize,
}

impl SyscallHandler for SetnsHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        if !sc.is_successful() {
            return Ok(());
        }
        let fd = self.fd.extract(sc)?;
        if let Some(FdMetadata::Pidfd(pid)) = fd.metadata() {
            actions.extend(state.process_inspection(sc.pid, *pid));
        }
        let fd_ns_type = match fd.metadata() {
            Some(FdMetadata::Namespace { type_, .. }) => Some(type_),
            _ => None,
        };
        let nstype = integer_arg(self.nstype.extract(sc)?)?;
        // Without a type, the namespace has the type of the descriptor, unknown for a namespace pinned at a path
        let typed_by_fd = nstype.value() == Some(0);
        if nstype.is_flag_set("CLONE_NEWUSER")
            || (typed_by_fd && fd_ns_type.is_none_or(|t| *t == NamespaceType::User))
        {
            actions.push(ProgramAction::JoinUserNamespace);
        }
        // Joining a mount namespace moves the root and working directory to its root
        if nstype.is_flag_set("CLONE_NEWNS")
            || (typed_by_fd && fd_ns_type == Some(&NamespaceType::Mnt))
        {
            let mut dirs = state.dirs.get_mut(sc.pid);
            dirs.root = PathBuf::from("/");
            dirs.cwd = PathBuf::from("/");
        }
        Ok(())
    }
}

/// Handler for exec-like syscalls
pub(crate) struct ExecHandler {
    pub relfd: Option<usize>,
    pub path: usize,
}

impl SyscallHandler for ExecHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let relfd = self.relfd.extract(sc)?;
        let path_expr = self.path.extract(sc)?;

        // A successful exec unshares the fd table
        if sc.is_successful() {
            state.proc_fd.split_fd_table(sc.pid);
        }

        let dirs = state.dirs.get(sc.pid);
        let mut next_path = resolve_path(path_arg(path_expr)?, relfd, &dirs);
        // The process gets its credentials from the first file of the chain that is not a script
        let mut privileges_checked = !sc.is_successful();
        while let Some(mut cur_path) = next_path {
            traverse_path(&mut cur_path, state, sc.pid, true, actions);
            actions.push(ProgramAction::Exec(cur_path.clone()));
            let shebang_interpreter = read_shebang_interpreter(&cur_path);
            if !privileges_checked && shebang_interpreter.is_none() {
                privileges_checked = true;
                let required_caps = exec_privileges(&cur_path).unwrap_or_else(|err| {
                    log::warn!(
                        "Failed to check whether executing {cur_path:?} grants privileges, assuming it does: {err}"
                    );
                    Some(capctl::Cap::iter().collect())
                });
                if let Some(caps) = required_caps {
                    actions.push(ProgramAction::ExecGrantingPrivileges(cur_path.clone()));
                    actions.extend(caps.iter().map(ProgramAction::RequestCapability));
                }
            }
            next_path = shebang_interpreter
                .or_else(|| read_elf_interpreter(&cur_path))
                .and_then(|interpreter| resolve_path(&interpreter, None, &dirs));
        }
        Ok(())
    }
}

/// Handler for syscalls sending a signal to a process or thread ID
pub(crate) struct KillHandler {
    pub pid: usize,
    pub sig: usize,
}

impl SyscallHandler for KillHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        _state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let pid = pid_arg(self.pid.extract(sc)?)?;
        let sig = self.sig.extract(sc)?;

        if kill_other(sc.pid, pid, sig)? {
            actions.push(ProgramAction::KillOther);
        }
        Ok(())
    }
}

/// Handler for `pidfd_send_signal` syscall
pub(crate) struct PidfdSendSignalHandler {
    pub pidfd: usize,
    pub sig: usize,
    pub flags: usize,
}

impl SyscallHandler for PidfdSendSignalHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        _state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let pidfd = self.pidfd.extract(sc)?;
        let sig = self.sig.extract(sc)?;
        let flags = integer_arg(self.flags.extract(sc)?)?;

        // The process group the process leads is signaled instead
        let pid = if flags.is_flag_set("PIDFD_SIGNAL_PROCESS_GROUP")
            || flags
                .value()
                .is_some_and(|v| v & i64::from(PIDFD_SIGNAL_PROCESS_GROUP) != 0)
        {
            None
        } else {
            pidfd_pid(pidfd)
        };
        if pid.map_or(Ok(true), |pid| kill_other(sc.pid, pid, sig))? {
            actions.push(ProgramAction::KillOther);
        }
        Ok(())
    }
}

/// Handler for `process_madvise` syscall
pub(crate) struct ProcessMadviseHandler {
    pub pidfd: usize,
}

impl SyscallHandler for ProcessMadviseHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        // A retained failure, like EAGAIN, comes after the check of the target
        let pidfd = self.pidfd.extract(sc)?;
        if ![PIDFD_SELF_THREAD, PIDFD_SELF_THREAD_GROUP].contains(&fd_number(pidfd)?)
            && state.process_inspection(sc.pid, pidfd_pid(pidfd)).is_some()
        {
            actions.push(ProgramAction::AdviseOnOtherProcessMemory);
        }
        Ok(())
    }
}

/// Handler for `perf_event_open` syscall
pub(crate) struct PerfEventOpenHandler {
    pub pid: usize,
    pub flags: usize,
}

impl SyscallHandler for PerfEventOpenHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        // The PID argument is a cgroup descriptor with this flag
        if integer_arg(self.flags.extract(sc)?)?.is_flag_set("PERF_FLAG_PID_CGROUP") {
            return Ok(());
        }
        let pid = pid_arg(self.pid.extract(sc)?)?;
        // -1 watches every process on a CPU, and 0 the caller
        if pid > 0 {
            actions.extend(state.process_inspection(sc.pid, Some(pid)));
        }
        Ok(())
    }
}

/// Handler for `prctl` syscall
pub(crate) struct PrctlHandler {
    pub option: usize,
    pub ambient_op: usize,
    pub ambient_cap: usize,
}

impl SyscallHandler for PrctlHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        _state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        if !integer_arg(self.option.extract(sc)?)?.is_flag_set("PR_CAP_AMBIENT")
            || !integer_arg(self.ambient_op.extract(sc)?)?.is_flag_set("PR_CAP_AMBIENT_RAISE")
        {
            return Ok(());
        }
        let cap = self.ambient_cap.extract(sc)?;
        match integer_arg(cap)? {
            IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(name)) => {
                actions.extend(known_cap(name).map(ProgramAction::RequestCapability));
            }
            // Capability strace has no name for
            IntegerExpressionValue::Literal(_) => {}
            _ => return Err(err_expr_type!(cap)),
        }
        Ok(())
    }
}

/// Handler for `sched_setscheduler` syscall
pub(crate) struct SetSchedulerHandler {
    pub policy: usize,
}

impl SyscallHandler for SetSchedulerHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        _state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let value = scheduling_policy_value(integer_arg(self.policy.extract(sc)?)?)?;
        let code = value & !SCHED_RESET_ON_FORK;
        let policy = POLICIES
            .into_iter()
            .find_map(|(_, c, policy)| (c == code).then_some(policy))
            .ok_or_else(|| err_value!(value, SchedulingPolicy))?;
        actions.push(ProgramAction::SetScheduler {
            policy,
            reset_on_fork: value & SCHED_RESET_ON_FORK != 0,
        });
        Ok(())
    }
}

#[derive(Debug)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct ProcessUids {
    real: uid_t,
    effective: uid_t,
    saved: uid_t,
    _fs: uid_t,
}

/// Decode a literal process ID argument
fn pid_arg(arg: &Expression) -> Result<pid_t, HandlerError> {
    let IntegerExpressionValue::Literal(pid) = integer_arg(arg)? else {
        return Err(err_expr_type!(arg));
    };
    pid_t::try_from(*pid).map_err(|_| err_value!(*pid, i64 => pid_t))
}

/// Check whether a signal sent to a process ID may reach a process its sender has no evident permission to signal
fn kill_other(sender: pid_t, target: pid_t, sig: &Expression) -> Result<bool, HandlerError> {
    let sig_name = match sig {
        Expression::Integer(IntegerExpression {
            value: IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(sig_name)),
            ..
        }) => Some(sig_name),
        Expression::Integer(IntegerExpression {
            value: IntegerExpressionValue::Literal(0),
            ..
        }) => None,
        _ => {
            return Err(err_expr_type!(sig));
        }
    };
    // https://man7.org/linux/man-pages/man2/kill.2.html
    if target > 0 {
        let session_id = |pid| unistd::getsid(Some(unistd::Pid::from_raw(pid)));
        if sig_name.is_some_and(|s| s == "SIGCONT")
            && session_id(target).is_ok_and(|sid| session_id(sender) == Ok(sid))
        {
            return Ok(false);
        }
        // Note: for signals that terminate the target process, most of the time we will
        // fail to parse target UIDs here because it is already dead,
        // which will lead to "under" hardening
        if let Ok(target_uids) = process_uids(target)
            && let Ok(sender_uids) = process_uids(sender)
            && [sender_uids.real, sender_uids.effective]
                .iter()
                .any(|uid| [target_uids.real, target_uids.saved].contains(uid))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Evaluate a scheduling policy argument, its policy and flag names included
fn scheduling_policy_value(value: &IntegerExpressionValue) -> Result<c_int, HandlerError> {
    match value {
        IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(name)) => POLICIES
            .iter()
            .map(|(n, v, _)| (*n, *v))
            .chain([("SCHED_RESET_ON_FORK", SCHED_RESET_ON_FORK)])
            .find_map(|(n, v)| (n == name).then_some(v))
            .ok_or_else(|| err_value!(name, c_int)),
        IntegerExpressionValue::BinaryOr(parts) => parts
            .iter()
            .try_fold(0, |acc, part| Ok(acc | scheduling_policy_value(part)?)),
        _ => value
            .value()
            .and_then(|v| c_int::try_from(v).ok())
            .ok_or_else(|| err_value!(value, c_int)),
    }
}

/// Get the capabilities a process executing a file requires, if the exec sets its user or group ID or grants it file
/// capabilities
fn exec_privileges(path: &Path) -> io::Result<Option<capctl::CapSet>> {
    let mode = fs::metadata(path)?.mode();
    let set_id = mode & S_ISUID != 0 || (mode & S_ISGID != 0 && mode & S_IXGRP != 0);
    let file_caps = match capctl::FileCaps::get_for_file(path) {
        Err(err) if err.raw_os_error() == Some(ENOTSUP) => None,
        file_caps => file_caps?,
    };
    Ok(match file_caps {
        Some(file_caps) if file_caps.effective => Some(file_caps.permitted),
        Some(_) => Some(capctl::CapSet::empty()),
        None => set_id.then(capctl::CapSet::empty),
    })
}

/// Get a capability by kernel name, if known
fn known_cap(name: &str) -> Option<capctl::Cap> {
    name.parse().ok()
}

/// Get the capabilities a member of the data argument of a `capset` call names
fn capability_set_caps(set: &Expression) -> Result<capctl::CapSet, HandlerError> {
    let parts = match integer_arg(set)? {
        IntegerExpressionValue::BinaryOr(parts) => parts.as_slice(),
        part => slice::from_ref(part),
    };
    let mut caps = capctl::CapSet::empty();
    for part in parts {
        match part {
            IntegerExpressionValue::LeftBitShift { bits, shift }
                if **bits == IntegerExpressionValue::Literal(1) =>
            {
                let IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(name)) = &**shift
                else {
                    return Err(err_expr_type!(set));
                };
                caps.add_all(known_cap(name));
            }
            // Bits strace has no name for
            IntegerExpressionValue::Literal(_) => {}
            _ => return Err(err_expr_type!(set)),
        }
    }
    Ok(caps)
}

/// Parse ELF and return interpreter path if we can
fn read_elf_interpreter(path: &Path) -> Option<PathBuf> {
    // TODO Find a way to parse only the first few pages
    let buf = fs::read(path).ok()?;
    let elf = elf::Elf::parse(&buf).ok()?;
    elf.interpreter.map(PathBuf::from)
}

/// Parse shebang and return interpreter path if we can
fn read_shebang_interpreter(path: &Path) -> Option<PathBuf> {
    let mut file = BufReader::new(File::open(path).ok()?);
    let mut line = String::new();
    file.read_line(&mut line).ok()?;
    line.strip_prefix("#!")
        .and_then(shlex::split)
        .and_then(|a| a.first().cloned())
        .map(PathBuf::from)
}

/// Get process Uid
/// See <https://man7.org/linux/man-pages/man5/proc_pid_status.5.html>
fn process_uids(pid: pid_t) -> anyhow::Result<ProcessUids> {
    let path: PathBuf = ["/proc", pid.to_string().as_str(), "status"]
        .iter()
        .collect();
    let file = File::open(&path).with_context(|| format!("Failed to open {path:?}"))?;
    read_process_uids(file)
}

fn read_process_uids<R>(reader: R) -> anyhow::Result<ProcessUids>
where
    R: Read,
{
    let reader = BufReader::new(reader);
    let (real, effective, saved, fs) = reader
        .lines()
        .map_while(Result::ok)
        .find_map(|l| l.strip_prefix("Uid:").map(ToOwned::to_owned))
        .ok_or_else(|| anyhow::anyhow!("Failed to parse process status file"))?
        .split_ascii_whitespace()
        .map(str::parse::<uid_t>)
        .collect_tuple()
        .ok_or_else(|| anyhow::anyhow!("Failed to parse process status file UID line"))?;
    Ok(ProcessUids {
        real: real.context("Failed to parse process real UID")?,
        effective: effective.context("Failed to parse process effective UID")?,
        saved: saved.context("Failed to parse process saved UID")?,
        _fs: fs.context("Failed to parse process FS UID")?,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        ffi::OsStr,
        iter,
        os::unix::{self, ffi::OsStrExt as _, fs::PermissionsExt as _},
    };

    use super::*;
    use crate::{
        strace::{ProcessEvent, TraceItem},
        summarize::{
            MAX_HELD_ITEMS,
            handlers::tests::{
                actions, binary_or_flags, buf_expr, call_item, clone3, decoded_fd_expr, dispatch,
                fd_expr, int_literal, item_actions, make_failed_syscall, make_syscall,
                named_symbol, proc_syscall, summarize_syscall,
            },
            program_state,
            syscall_map::SYSCALL_MAP,
        },
    };

    /// Process ID above the kernel's `PID_MAX_LIMIT`, of no process
    const NO_SUCH_PID: i64 = 4_194_305;

    /// Flags of a `clone3` call creating a thread
    const THREAD_FLAGS: &[&str] = &[
        "CLONE_VM",
        "CLONE_FS",
        "CLONE_FILES",
        "CLONE_SIGHAND",
        "CLONE_THREAD",
    ];

    /// Build a path syscall made by a process
    fn path_syscall(pid: pid_t, name: &str, path: impl AsRef<[u8]>) -> Syscall {
        proc_syscall(pid, name, vec![buf_expr(path.as_ref())], 0)
    }

    /// Build a successful syscall made by the test process
    fn own_syscall(name: &str, args: Vec<Expression>) -> Syscall {
        let mut sc = make_syscall(name, args, 0);
        sc.pid = unistd::getpid().as_raw();
        sc
    }

    /// Summarize a call made after process 1000 created thread 1001 and forked process 2000
    fn inspection_actions(call: Syscall) -> Vec<ProgramAction> {
        actions([
            clone3(1000, 1001, THREAD_FLAGS),
            proc_syscall(1000, "fork", vec![], 2000),
            call,
        ])
    }

    /// Build the argument lists of every signal sending syscall but `kill`, targeting a thread, and a process if
    /// the syscall takes both
    fn signal_args(process: i64, thread: i64) -> [(&'static str, Vec<Expression>); 5] {
        [
            ("tkill", vec![int_literal(thread), int_literal(0)]),
            (
                "tgkill",
                vec![
                    int_literal(process),
                    int_literal(thread),
                    named_symbol("SIGTERM"),
                ],
            ),
            ("rt_sigqueueinfo", vec![int_literal(thread), int_literal(0)]),
            (
                "rt_tgsigqueueinfo",
                vec![int_literal(process), int_literal(thread), int_literal(0)],
            ),
            (
                "pidfd_send_signal",
                vec![
                    decoded_fd_expr(3, &format!("pid:{thread}")),
                    int_literal(0),
                    named_symbol("NULL"),
                    int_literal(0),
                ],
            ),
        ]
    }

    #[test]
    fn read_process_uids_works() {
        let data = "Name:	bat
Umask:	0022
State:	R (running)
Tgid:	144479
Ngid:	0
Pid:	144479
PPid:	2725
TracerPid:	0
Uid:	1001	1002	1003	1004
Gid:	1000	1000	1000	1000
FDSize:	64
Groups:	50 964 968 998 1000
NStgid:	144479
NSpid:	144479
NSpgid:	144479
NSsid:	2725
Kthread:	0
VmPeak:	  151444 kB
VmSize:	   86016 kB
VmLck:	       0 kB
VmPin:	       0 kB
VmHWM:	    7468 kB
VmRSS:	    7468 kB
RssAnon:	    1288 kB
RssFile:	    6180 kB
RssShmem:	       0 kB
VmData:	    2620 kB
VmStk:	     144 kB
VmExe:	    2784 kB
VmLib:	    8388 kB
VmPTE:	      84 kB
VmSwap:	       0 kB
HugetlbPages:	       0 kB
CoreDumping:	0
THP_enabled:	1
untag_mask:	0xffffffffffffffff
Threads:	2
SigQ:	2/256555
SigPnd:	0000000000000000
ShdPnd:	0000000000000000
SigBlk:	0000000000000000
SigIgn:	0000000000001000
SigCgt:	0000000100000440
CapInh:	0000000800000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000
NoNewPrivs:	0
Seccomp:	0
Seccomp_filters:	0
Speculation_Store_Bypass:	thread vulnerable
SpeculationIndirectBranch:	conditional enabled
Cpus_allowed:	ffffffff
Cpus_allowed_list:	0-31
Mems_allowed:	00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000001
Mems_allowed_list:	0
voluntary_ctxt_switches:	0
nonvoluntary_ctxt_switches:	1
x86_Thread_features:
x86_Thread_features_locked:
".as_bytes();
        assert_eq!(
            read_process_uids(data).unwrap(),
            ProcessUids {
                real: 1001,
                effective: 1002,
                saved: 1003,
                _fs: 1004
            }
        );
    }

    // fchdir(3) with fd metadata pointing to /a
    #[test]
    fn fchdir_to_descriptor_path() {
        assert_eq!(
            actions([
                proc_syscall(1000, "fchdir", vec![fd_expr(3, "/a")], 0),
                path_syscall(1000, "mkdir", "rel"),
            ]),
            vec![
                ProgramAction::Read("/a".into()),
                ProgramAction::Create("/a/rel".into()),
            ]
        );
    }

    // A descriptor of unknown path leaves the working directory unchanged
    #[test]
    fn fchdir_to_unknown_descriptor() {
        assert_eq!(
            actions([
                proc_syscall(1000, "fchdir", vec![int_literal(3)], 0),
                path_syscall(1000, "mkdir", "rel"),
            ]),
            vec![ProgramAction::Create("/rel".into())]
        );
    }

    #[test]
    fn chroot_resolves_absolute_paths() {
        // An absolute `chdir` starts at the new root
        assert_eq!(
            actions([
                path_syscall(1000, "chroot", "/jail"),
                path_syscall(1000, "chdir", "/"),
                path_syscall(1000, "mkdir", "/sub/new"),
                path_syscall(1000, "mkdir", "rel"),
            ]),
            vec![
                ProgramAction::Read("/jail".into()),
                ProgramAction::Create("/jail/sub/new".into()),
                ProgramAction::Create("/jail/rel".into()),
            ]
        );
    }

    #[test]
    fn chroot_bounds_path_walks() {
        // An absolute symlink target restarts from the root, and `..` stops at it
        let jail = tempfile::tempdir().unwrap();
        unix::fs::symlink("/target", jail.path().join("link")).unwrap();
        fs::write(jail.path().join("target"), "").unwrap();
        assert_eq!(
            actions([
                path_syscall(1000, "chroot", jail.path().as_os_str().as_bytes()),
                path_syscall(1000, "stat", "/link"),
                path_syscall(1000, "stat", "/../file"),
                path_syscall(1000, "execve", "/link"),
                path_syscall(1000, "chdir", "/link"),
            ]),
            vec![
                ProgramAction::Read(jail.path().to_owned()),
                ProgramAction::Read(jail.path().join("link")),
                ProgramAction::Read(jail.path().join("target")),
                ProgramAction::Read(jail.path().join("file")),
                ProgramAction::Read(jail.path().join("link")),
                ProgramAction::Exec(jail.path().join("target")),
                ProgramAction::Read(jail.path().join("link")),
                ProgramAction::Read(jail.path().join("target")),
            ]
        );
    }

    #[test]
    fn chroot_bounds_open_walks() {
        // An open walks absolute symlink targets from the process root, whatever path its returned descriptor has
        let jail = tempfile::tempdir().unwrap();
        File::create(jail.path().join("target")).unwrap();
        unix::fs::symlink("/alias", jail.path().join("link")).unwrap();
        unix::fs::symlink("target", jail.path().join("alias")).unwrap();
        let mut open = make_syscall(
            "open",
            vec![buf_expr(b"/link"), binary_or_flags(&["O_RDONLY"])],
            3,
        );
        open.ret_val = Some(IntegerExpression {
            value: IntegerExpressionValue::Literal(3),
            metadata: Some(Box::new(FdMetadata::Path(jail.path().join("target")))),
        });
        assert_eq!(
            actions([
                path_syscall(1000, "chroot", jail.path().as_os_str().as_bytes()),
                open,
            ]),
            vec![
                ProgramAction::Read(jail.path().to_owned()),
                ProgramAction::Read(jail.path().join("link")),
                ProgramAction::Read(jail.path().join("alias")),
                ProgramAction::Read(jail.path().join("target")),
            ]
        );
    }

    #[test]
    fn chroot_bounds_rename_walks() {
        let jail = tempfile::tempdir().unwrap();
        unix::fs::symlink("/target", jail.path().join("link")).unwrap();
        let old = jail.path().join("target/old");
        let new = jail.path().join("target/new");
        assert_eq!(
            actions([
                path_syscall(1000, "chroot", jail.path().as_os_str().as_bytes()),
                proc_syscall(
                    1000,
                    "rename",
                    vec![buf_expr(b"/link/old"), buf_expr(b"/link/new")],
                    0,
                ),
            ]),
            vec![
                ProgramAction::Read(jail.path().to_owned()),
                ProgramAction::Read(jail.path().join("link")),
                ProgramAction::Read(old.clone()),
                ProgramAction::Remove(old.clone()),
                ProgramAction::Create(new.clone()),
                ProgramAction::RequireNoMountWithin(old),
                ProgramAction::RequireSameMount(new, jail.path().join("target")),
            ]
        );
    }

    #[test]
    fn chroot_bounds_socket_walks() {
        let jail = tempfile::tempdir().unwrap();
        unix::fs::symlink("/target", jail.path().join("link")).unwrap();
        let addr = Expression::Struct(HashMap::from([
            ("sa_family".to_owned(), named_symbol("AF_UNIX")),
            ("sun_path".to_owned(), buf_expr(b"/link/socket")),
        ]));
        let socket = jail.path().join("target/socket");
        assert_eq!(
            actions([
                path_syscall(1000, "chroot", jail.path().as_os_str().as_bytes()),
                proc_syscall(
                    1000,
                    "bind",
                    vec![int_literal(3), addr, int_literal(110)],
                    0
                ),
            ]),
            vec![
                ProgramAction::Read(jail.path().to_owned()),
                ProgramAction::Read(jail.path().join("link")),
                ProgramAction::Create(socket.clone()),
                ProgramAction::BindUnixSocket(socket),
            ]
        );
    }

    #[test]
    fn chroot_resolves_interpreters() {
        let jail = tempfile::tempdir().unwrap();
        fs::write(jail.path().join("script"), "#!/bin/sh\n").unwrap();
        fs::create_dir(jail.path().join("bin")).unwrap();
        fs::write(jail.path().join("bin/sh"), "").unwrap();
        assert_eq!(
            actions([
                path_syscall(1000, "chroot", jail.path().as_os_str().as_bytes()),
                path_syscall(1000, "execve", "/script"),
            ]),
            vec![
                ProgramAction::Read(jail.path().to_owned()),
                ProgramAction::Exec(jail.path().join("script")),
                ProgramAction::Exec(jail.path().join("bin/sh")),
            ]
        );
    }

    /// Create a file with a mode, holding a shebang line if an interpreter is given
    fn mode_file(path: &Path, mode: u32, interpreter: Option<&Path>) {
        let content = interpreter.map_or_else(String::new, |i| format!("#!{}\n", i.display()));
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn exec_granting_privileges() {
        let dir = tempfile::tempdir().unwrap();
        for (mode, errno, grants) in [
            (0o4755, None, true),
            (0o2755, None, true),
            (0o2745, None, false),
            (0o755, None, false),
            (0o4755, Some("EAGAIN"), false),
        ] {
            let path = dir.path().join(format!("{mode:o}"));
            mode_file(&path, mode, None);
            let path_arg = path.as_os_str().as_bytes();
            let sc = match errno {
                Some(errno) => make_failed_syscall("execve", vec![buf_expr(path_arg)], errno),
                None => path_syscall(1000, "execve", path_arg),
            };
            let mut expected = vec![ProgramAction::Exec(path.clone())];
            if grants {
                expected.push(ProgramAction::ExecGrantingPrivileges(path));
            }
            assert_eq!(actions([sc]), expected);
        }
    }

    #[test]
    fn exec_granting_privileges_missing_file() {
        let path = tempfile::tempdir().unwrap().path().join("missing");
        let expected: Vec<_> = [
            ProgramAction::Exec(path.clone()),
            ProgramAction::ExecGrantingPrivileges(path.clone()),
        ]
        .into_iter()
        .chain(capctl::Cap::iter().map(ProgramAction::RequestCapability))
        .collect();
        assert_eq!(
            actions([path_syscall(1000, "execve", path.as_os_str().as_bytes())]),
            expected
        );
    }

    #[test]
    fn exec_granting_privileges_unsupported_attributes() {
        // A file on a filesystem supporting no extended attribute
        let path = Path::new("/proc/version");
        assert_eq!(
            actions([path_syscall(1000, "execve", path.as_os_str().as_bytes())]),
            [ProgramAction::Exec(path.to_owned())]
        );
    }

    #[test]
    fn exec_granting_privileges_script() {
        // The privileges come from the interpreter a script names, not from the script
        let dir = tempfile::tempdir().unwrap();
        let interpreter = dir.path().join("interpreter");
        let script = dir.path().join("script");
        for (script_mode, interpreter_mode, grants) in
            [(0o4755, 0o755, false), (0o755, 0o4755, true)]
        {
            mode_file(&interpreter, interpreter_mode, None);
            mode_file(&script, script_mode, Some(&interpreter));
            let mut expected = vec![
                ProgramAction::Exec(script.clone()),
                ProgramAction::Exec(interpreter.clone()),
            ];
            if grants {
                expected.push(ProgramAction::ExecGrantingPrivileges(interpreter.clone()));
            }
            assert_eq!(
                actions([path_syscall(1000, "execve", script.as_os_str().as_bytes())]),
                expected
            );
        }
    }

    /// Build a member of the data argument of a `capset` call, naming capabilities and holding unnamed bits
    fn capability_set(names: &[&str], unnamed: Option<i64>) -> Expression {
        let mut parts: Vec<_> = names
            .iter()
            .map(|name| IntegerExpressionValue::LeftBitShift {
                bits: Box::new(IntegerExpressionValue::Literal(1)),
                shift: Box::new(IntegerExpressionValue::NamedSymbol(
                    NamedSymbol::Unambiguous((*name).to_owned()),
                )),
            })
            .chain(unnamed.map(IntegerExpressionValue::Literal))
            .collect();
        let value = match parts.len() {
            0 => IntegerExpressionValue::Literal(0),
            1 => parts.remove(0),
            _ => IntegerExpressionValue::BinaryOr(parts),
        };
        Expression::Integer(IntegerExpression {
            value,
            metadata: None,
        })
    }

    /// Build the arguments of a `capset` call setting the effective, permitted and inheritable sets
    fn capset_args(
        effective: Expression,
        permitted: Expression,
        inheritable: Expression,
    ) -> Vec<Expression> {
        vec![
            Expression::Struct(HashMap::from([
                (
                    "version".to_owned(),
                    named_symbol("_LINUX_CAPABILITY_VERSION_3"),
                ),
                ("pid".to_owned(), int_literal(0)),
            ])),
            Expression::Struct(HashMap::from([
                ("effective".to_owned(), effective),
                ("permitted".to_owned(), permitted),
                ("inheritable".to_owned(), inheritable),
            ])),
        ]
    }

    #[test]
    fn capset_requests_capabilities() {
        let args = capset_args(
            capability_set(&["CAP_SYS_TIME"], None),
            capability_set(&["CAP_SYS_TIME", "CAP_WAKE_ALARM"], Some(0xffff_fe00)),
            capability_set(&["CAP_MKNOD"], None),
        );
        assert_eq!(
            actions([make_syscall("capset", args.clone(), 0)]),
            [
                capctl::Cap::SYS_TIME,
                capctl::Cap::MKNOD,
                capctl::Cap::WAKE_ALARM
            ]
            .map(ProgramAction::RequestCapability)
        );
        // Refused by the kernel
        assert!(actions([make_failed_syscall("capset", args, "EPERM")]).is_empty());
        // Empty sets
        let empty = || capability_set(&[], None);
        assert!(
            actions([make_syscall(
                "capset",
                capset_args(empty(), empty(), empty()),
                0
            )])
            .is_empty()
        );
    }

    #[test]
    fn prctl_ambient_raise_requests_capability() {
        let prctl = |args: &[Expression]| make_syscall("prctl", args.to_vec(), 0);
        let ambient = |op| {
            prctl(&[
                named_symbol("PR_CAP_AMBIENT"),
                named_symbol(op),
                named_symbol("CAP_SYS_TIME"),
                int_literal(0),
                int_literal(0),
            ])
        };
        assert_eq!(
            actions([ambient("PR_CAP_AMBIENT_RAISE")]),
            [ProgramAction::RequestCapability(capctl::Cap::SYS_TIME)]
        );
        assert!(
            actions([
                ambient("PR_CAP_AMBIENT_IS_SET"),
                ambient("PR_CAP_AMBIENT_LOWER"),
                prctl(&[
                    named_symbol("PR_CAPBSET_READ"),
                    named_symbol("CAP_SYS_TIME")
                ]),
                prctl(&[named_symbol("PR_SET_NAME"), buf_expr(b"name")]),
            ])
            .is_empty()
        );
    }

    #[test]
    fn chroot_keeps_descriptor_paths() {
        assert_eq!(
            actions([
                path_syscall(1000, "chroot", "/jail"),
                proc_syscall(1000, "fstat", vec![fd_expr(3, "/etc/hosts")], 0),
            ]),
            vec![
                ProgramAction::Read("/jail".into()),
                ProgramAction::Read("/etc/hosts".into()),
            ]
        );
    }

    /// Build a `pivot_root` call
    fn pivot_root(pid: pid_t, new_root: impl AsRef<OsStr>, put_old: impl AsRef<OsStr>) -> Syscall {
        proc_syscall(
            pid,
            "pivot_root",
            vec![
                buf_expr(new_root.as_ref().as_bytes()),
                buf_expr(put_old.as_ref().as_bytes()),
            ],
            0,
        )
    }

    #[test]
    fn pivot_root_follows_final_symlinks() {
        // Both paths follow their symlinks
        let tmp_dir = tempfile::tempdir().unwrap();
        let jail = tmp_dir.path().join("jail");
        let link = tmp_dir.path().join("link");
        fs::create_dir(&jail).unwrap();
        unix::fs::symlink(&jail, &link).unwrap();
        assert_eq!(
            actions([pivot_root(1000, &link, &link)]),
            vec![
                ProgramAction::Read(link.clone()),
                ProgramAction::Read(jail.clone()),
                ProgramAction::PivotRoot(jail.clone()),
                ProgramAction::Read(link),
                ProgramAction::Read(jail),
            ]
        );
    }

    #[test]
    fn pivot_root_rebases_working_directory() {
        // The root keeps its path, a working directory at or below the new root its place below the root, and one
        // outside it is left alone
        for (cwd, new_root, put_old, expected) in [
            (
                "/jail",
                ".",
                "old",
                vec![
                    ProgramAction::Read("/jail".into()),
                    ProgramAction::PivotRoot("/jail".into()),
                    ProgramAction::Read("/jail/old".into()),
                    ProgramAction::Create("/absolute".into()),
                    ProgramAction::Read("/".into()),
                    ProgramAction::Create("/new".into()),
                    ProgramAction::Create("/rel".into()),
                ],
            ),
            (
                "/jail/sub",
                "/jail",
                "/jail/old",
                vec![
                    ProgramAction::Read("/jail/sub".into()),
                    ProgramAction::Read("/jail".into()),
                    ProgramAction::PivotRoot("/jail".into()),
                    ProgramAction::Read("/jail/old".into()),
                    ProgramAction::Create("/absolute".into()),
                    ProgramAction::Read("/sub".into()),
                    ProgramAction::Create("/sub/new".into()),
                    ProgramAction::Create("/sub/rel".into()),
                ],
            ),
            (
                "/srv",
                "/jail",
                "/jail/old",
                vec![
                    ProgramAction::Read("/srv".into()),
                    ProgramAction::Read("/jail".into()),
                    ProgramAction::PivotRoot("/jail".into()),
                    ProgramAction::Read("/jail/old".into()),
                    ProgramAction::Create("/absolute".into()),
                    ProgramAction::Read("/srv".into()),
                    ProgramAction::Create("/srv/new".into()),
                    ProgramAction::Create("/srv/rel".into()),
                ],
            ),
        ] {
            assert_eq!(
                actions([
                    path_syscall(1000, "chdir", cwd),
                    pivot_root(1000, new_root, put_old),
                    path_syscall(1000, "mkdir", "/absolute"),
                    path_syscall(1000, "chroot", "."),
                    path_syscall(1000, "mkdir", "/new"),
                    path_syscall(1000, "mkdir", "rel"),
                ]),
                expected
            );
        }
    }

    #[test]
    fn child_dirs_copied() {
        // Each process changes its own directories after a fork
        assert_eq!(
            actions([
                path_syscall(1000, "chdir", "/a"),
                proc_syscall(1000, "fork", vec![], 2000),
                path_syscall(2000, "chdir", "/"),
                path_syscall(2000, "chroot", "/jail"),
                path_syscall(1000, "mkdir", "rel"),
                path_syscall(1000, "mkdir", "/abs"),
            ]),
            vec![
                ProgramAction::Read("/a".into()),
                ProgramAction::Read("/".into()),
                ProgramAction::Read("/jail".into()),
                ProgramAction::Create("/a/rel".into()),
                ProgramAction::Create("/abs".into()),
            ]
        );
    }

    #[test]
    fn child_root_inherited() {
        // A child keeps the root of its parent, copied at a fork or at an unshare
        assert_eq!(
            actions([
                path_syscall(1000, "chroot", "/jail"),
                proc_syscall(1000, "fork", vec![], 2000),
                clone3(1000, 3000, &["CLONE_FS"]),
                proc_syscall(3000, "unshare", vec![named_symbol("CLONE_FS")], 0),
                path_syscall(2000, "mkdir", "/a"),
                path_syscall(3000, "mkdir", "/b"),
            ]),
            vec![
                ProgramAction::Read("/jail".into()),
                ProgramAction::Create("/jail/a".into()),
                ProgramAction::Create("/jail/b".into()),
            ]
        );
    }

    #[test]
    fn clone_fs_dirs_shared() {
        // A child created with `CLONE_FS` changes the directories of its parent
        assert_eq!(
            actions([
                clone3(
                    1000,
                    2000,
                    &["CLONE_VM", "CLONE_FS", "CLONE_SIGHAND", "CLONE_THREAD"],
                ),
                path_syscall(1000, "chdir", "/a"),
                path_syscall(2000, "chdir", "/b"),
                path_syscall(2000, "chroot", "/jail"),
                path_syscall(1000, "mkdir", "rel"),
                path_syscall(1000, "mkdir", "/abs"),
            ]),
            vec![
                ProgramAction::Read("/a".into()),
                ProgramAction::Read("/b".into()),
                ProgramAction::Read("/jail".into()),
                ProgramAction::Create("/b/rel".into()),
                ProgramAction::Create("/jail/abs".into()),
            ]
        );
    }

    #[test]
    fn unshare_splits_dirs() {
        for flag in ["CLONE_FS", "CLONE_NEWNS", "CLONE_NEWUSER"] {
            assert_eq!(
                actions([
                    path_syscall(1000, "chdir", "/a"),
                    clone3(1000, 2000, &["CLONE_FS"]),
                    proc_syscall(2000, "unshare", vec![named_symbol(flag)], 0),
                    path_syscall(2000, "chdir", "/b"),
                    path_syscall(1000, "mkdir", "rel"),
                ]),
                vec![
                    ProgramAction::Read("/a".into()),
                    ProgramAction::Read("/b".into()),
                    ProgramAction::Create("/a/rel".into()),
                ]
            );
        }
    }

    #[test]
    fn setns_user_namespace_join() {
        let pidfd = || decoded_fd_expr(3, "pid:781");
        for (fd, nstype, joins) in [
            (pidfd(), named_symbol("CLONE_NEWUSER"), true),
            (
                pidfd(),
                binary_or_flags(&["CLONE_NEWUSER", "CLONE_NEWNS"]),
                true,
            ),
            (fd_expr(3, "user:[4026532281]"), int_literal(0), true),
            (
                fd_expr(3, "user:[4026532281]"),
                named_symbol("CLONE_NEWUSER"),
                true,
            ),
            (fd_expr(3, "/run/userns/pinned"), int_literal(0), true),
            (int_literal(3), int_literal(0), true),
            (fd_expr(3, "net:[4026531840]"), int_literal(0), false),
            (fd_expr(3, "cgroup:[4026531840]"), int_literal(0), false),
            (fd_expr(3, "ipc:[4026531840]"), int_literal(0), false),
            (fd_expr(3, "mnt:[4026531840]"), int_literal(0), false),
            // A namespace descriptor names no process
            (fd_expr(3, "pid:[4026531840]"), int_literal(0), false),
            (fd_expr(3, "time:[4026531840]"), int_literal(0), false),
            (fd_expr(3, "uts:[4026531840]"), int_literal(0), false),
            (
                fd_expr(3, "/run/netns/corpus"),
                named_symbol("CLONE_NEWNET"),
                false,
            ),
            (pidfd(), named_symbol("CLONE_NEWNET"), false),
        ] {
            // The pidfd names a process outside the trace
            let mut expected: Vec<_> = (fd == pidfd())
                .then_some(ProgramAction::InspectUntracedProcess)
                .into_iter()
                .collect();
            expected.extend(joins.then_some(ProgramAction::JoinUserNamespace));
            let sc = make_syscall("setns", vec![fd, nstype], 0);
            assert_eq!(actions([sc]), expected);
        }

        // Called directly, the summarizer dropping a failed call before its handler
        let sc = make_failed_syscall(
            "setns",
            vec![pidfd(), named_symbol("CLONE_NEWUSER")],
            "EINVAL",
        );
        let mut actions = vec![];
        dispatch(&sc, &mut actions, &mut program_state());
        assert!(actions.is_empty());
    }

    #[test]
    fn setns_mount_namespace_join() {
        // A mount namespace join moves the root and working directory to the namespace root
        let pidfd = || decoded_fd_expr(3, "pid:781");
        for (fd, nstype, joins_user, dir) in [
            (fd_expr(3, "mnt:[4026531841]"), int_literal(0), false, "/"),
            (
                fd_expr(3, "mnt:[4026531841]"),
                named_symbol("CLONE_NEWNS"),
                false,
                "/",
            ),
            (
                pidfd(),
                binary_or_flags(&["CLONE_NEWNS", "CLONE_NEWNET"]),
                false,
                "/",
            ),
            (
                pidfd(),
                binary_or_flags(&["CLONE_NEWUSER", "CLONE_NEWNS"]),
                true,
                "/",
            ),
            (
                fd_expr(3, "net:[4026531840]"),
                int_literal(0),
                false,
                "/jail",
            ),
            (pidfd(), named_symbol("CLONE_NEWNET"), false, "/jail"),
            // A namespace pinned at a path has an unknown type
            (
                fd_expr(3, "/run/mntns/pinned"),
                int_literal(0),
                true,
                "/jail",
            ),
        ] {
            let dir = Path::new(dir);
            let mut expected = vec![ProgramAction::Read("/jail".into())];
            // The pidfd names a process outside the trace
            expected.extend((fd == pidfd()).then_some(ProgramAction::InspectUntracedProcess));
            expected.extend(joins_user.then_some(ProgramAction::JoinUserNamespace));
            expected.extend([
                ProgramAction::Create(dir.join("abs")),
                ProgramAction::Create(dir.join("rel")),
            ]);
            assert_eq!(
                actions([
                    path_syscall(1000, "chroot", "/jail"),
                    path_syscall(1000, "chdir", "/"),
                    proc_syscall(1000, "setns", vec![fd, nstype], 0),
                    path_syscall(1000, "mkdir", "/abs"),
                    path_syscall(1000, "mkdir", "rel"),
                ]),
                expected
            );
        }
    }

    #[test]
    fn pidfd_process_inspection() {
        // Reaching the descriptors or namespaces of a process through its pidfd accesses it
        let untraced = Some(ProgramAction::InspectUntracedProcess);
        let traced = Some(ProgramAction::InspectTracedProcess);
        for (pidfd, expected) in [
            (decoded_fd_expr(3, "pid:3000"), untraced.clone()),
            // A process outside the tracer's PID namespace, in each pidfd path form
            (decoded_fd_expr(3, "pidfd:[12345]"), untraced.clone()),
            (decoded_fd_expr(3, "anon_inode:[pidfd]"), untraced.clone()),
            // A pidfd path that strace without pidfs support decodes as a file path
            (fd_expr(3, "pidfd:[12345]"), untraced),
            (decoded_fd_expr(3, "pid:2000"), traced),
            // The caller's own thread group
            (decoded_fd_expr(3, "pid:1001"), None),
            (decoded_fd_expr(3, "pid:1000"), None),
        ] {
            for call in [
                proc_syscall(
                    1000,
                    "setns",
                    vec![pidfd.clone(), named_symbol("CLONE_NEWNET")],
                    0,
                ),
                proc_syscall(
                    1000,
                    "pidfd_getfd",
                    vec![pidfd.clone(), int_literal(0), int_literal(0)],
                    4,
                ),
                proc_syscall(
                    1000,
                    "ioctl",
                    vec![
                        pidfd.clone(),
                        named_symbol("PIDFD_GET_NET_NAMESPACE"),
                        int_literal(0),
                    ],
                    4,
                ),
            ] {
                assert_eq!(inspection_actions(call), expected.as_slice());
            }
        }
    }

    #[test]
    fn process_madvise_other_process() {
        let advice = Some(ProgramAction::AdviseOnOtherProcessMemory);
        for (pidfd, expected) in [
            (decoded_fd_expr(3, "pid:3000"), advice.clone()),
            (decoded_fd_expr(3, "pidfd:[12345]"), advice.clone()),
            (decoded_fd_expr(3, "anon_inode:[pidfd]"), advice.clone()),
            (decoded_fd_expr(3, "pid:2000"), advice),
            // The caller's own thread group, by pidfd or by sentinel
            (decoded_fd_expr(3, "pid:1001"), None),
            (decoded_fd_expr(3, "pid:1000"), None),
            // PIDFD_SELF_THREAD
            (int_literal(-10000), None),
            // PIDFD_SELF_THREAD_GROUP
            (int_literal(-10001), None),
        ] {
            let args = vec![
                pidfd,
                named_symbol("NULL"),
                int_literal(0),
                named_symbol("MADV_COLD"),
                int_literal(0),
            ];
            let failed = make_failed_syscall("process_madvise", args.clone(), "EAGAIN");
            for call in [proc_syscall(1000, "process_madvise", args, 0), failed] {
                assert_eq!(inspection_actions(call), expected.as_slice());
            }
        }
    }

    #[test]
    fn perf_event_open_other_process() {
        let cloexec = named_symbol("PERF_FLAG_FD_CLOEXEC");
        let traced = Some(ProgramAction::InspectTracedProcess);
        for (pid, flags, expected) in [
            (2000, cloexec.clone(), traced.clone()),
            (2000, int_literal(0), traced),
            (
                3000,
                cloexec.clone(),
                Some(ProgramAction::InspectUntracedProcess),
            ),
            // The caller's own thread group
            (1001, cloexec.clone(), None),
            (0, cloexec.clone(), None),
            // Every process on the CPU
            (-1, cloexec.clone(), None),
            // A cgroup descriptor
            (
                3,
                binary_or_flags(&["PERF_FLAG_PID_CGROUP", "PERF_FLAG_FD_CLOEXEC"]),
                None,
            ),
        ] {
            let args = vec![
                named_symbol("NULL"),
                int_literal(pid),
                int_literal(0),
                int_literal(-1),
                flags,
            ];
            assert_eq!(
                inspection_actions(proc_syscall(1000, "perf_event_open", args, 4)),
                expected.as_slice()
            );
        }
    }

    #[test]
    fn thread_group_inspection() {
        // A thread is in the thread group of its creator until it exits or takes the place of its leader
        let readlink =
            |pid, target: pid_t| path_syscall(pid, "readlink", format!("/proc/{target}/exe"));
        let traced = ProgramAction::InspectTracedProcess;
        let exe = |pid: pid_t| PathBuf::from(format!("/proc/{pid}/exe"));
        let read = |pid| ProgramAction::Read(exe(pid));
        let same_mount = |pid| ProgramAction::RequireSameMount(exe(pid), "/proc".into());
        assert_eq!(
            item_actions([
                call_item(clone3(1000, 1001, THREAD_FLAGS)),
                call_item(clone3(1001, 1002, THREAD_FLAGS)),
                call_item(proc_syscall(1000, "fork", vec![], 2000)),
                call_item(readlink(1001, 1000)),
                call_item(readlink(1002, 1001)),
                call_item(readlink(2000, 1001)),
                call_item(readlink(1000, 2000)),
                // PIDs of exited or superseding threads, reused by processes
                TraceItem::Process(ProcessEvent::Exit { pid: 1001 }),
                TraceItem::Process(ProcessEvent::Superseded {
                    leader_pid: 1000,
                    exec_tid: 1002,
                }),
                call_item(proc_syscall(2000, "fork", vec![], 1001)),
                call_item(proc_syscall(2000, "fork", vec![], 1002)),
                call_item(readlink(1001, 1000)),
                call_item(readlink(1002, 1000)),
            ]),
            [
                read(1000),
                same_mount(1000),
                read(1001),
                same_mount(1001),
                traced.clone(),
                read(1001),
                same_mount(1001),
                traced.clone(),
                read(2000),
                same_mount(2000),
                traced.clone(),
                read(1000),
                same_mount(1000),
                traced,
                read(1000),
                same_mount(1000),
            ]
        );
    }

    #[test]
    fn child_calls_before_creation() {
        // The calls a vfork child makes before it executes come before the parent's `vfork` line
        assert_eq!(
            actions([
                path_syscall(1000, "chdir", "/a"),
                path_syscall(2000, "chdir", "sub"),
                path_syscall(2000, "chdir", "nested"),
                proc_syscall(1000, "vfork", vec![], 2000),
                path_syscall(2000, "mkdir", "new"),
            ]),
            vec![
                ProgramAction::Read("/a".into()),
                ProgramAction::Read("/a/sub".into()),
                ProgramAction::Read("/a/sub/nested".into()),
                ProgramAction::Create("/a/sub/nested/new".into()),
            ]
        );
    }

    #[test]
    fn reused_pid_calls_before_creation() {
        // The calls a vfork child makes before its creation line are held, even when an exited process had its PID
        assert_eq!(
            item_actions([
                call_item(path_syscall(1000, "chdir", "/a")),
                call_item(proc_syscall(1000, "fork", vec![], 2000)),
                TraceItem::Process(ProcessEvent::Exit { pid: 2000 }),
                call_item(path_syscall(2000, "chdir", "sub")),
                call_item(proc_syscall(1000, "vfork", vec![], 2000)),
                call_item(path_syscall(2000, "mkdir", "new")),
            ]),
            vec![
                ProgramAction::Read("/a".into()),
                ProgramAction::Read("/a/sub".into()),
                ProgramAction::Create("/a/sub/new".into()),
            ]
        );
    }

    #[test]
    fn released_thread_keeps_thread_group() {
        // A thread created by a released call of a process of unknown creation stays in its creator's thread group
        assert_eq!(
            actions([
                path_syscall(1000, "chdir", "/"),
                clone3(2000, 2001, THREAD_FLAGS),
                path_syscall(2001, "readlink", "/proc/2000/exe"),
            ]),
            [
                ProgramAction::Read("/".into()),
                ProgramAction::Read("/proc/2000/exe".into()),
                ProgramAction::RequireSameMount("/proc/2000/exe".into(), "/proc".into()),
            ]
        );
    }

    #[test]
    fn exit_before_creation() {
        // A process exit printed before its creation line applies after the process's earlier calls
        assert_eq!(
            item_actions([
                call_item(path_syscall(1000, "chdir", "/a")),
                call_item(path_syscall(2000, "chdir", "first")),
                TraceItem::Process(ProcessEvent::Exit { pid: 2000 }),
                call_item(proc_syscall(1000, "fork", vec![], 2000)),
                call_item(path_syscall(2000, "chdir", "second")),
                call_item(proc_syscall(1000, "vfork", vec![], 2000)),
                call_item(path_syscall(2000, "mkdir", "new")),
            ]),
            vec![
                ProgramAction::Read("/a".into()),
                ProgramAction::Read("/a/first".into()),
                ProgramAction::Read("/a/second".into()),
                ProgramAction::Create("/a/second/new".into()),
            ]
        );
    }

    #[test]
    fn reused_exec_tid_calls_before_creation() {
        // The calls a vfork child makes before its creation line are held, even when a thread that executed a program
        // had its ID
        assert_eq!(
            item_actions([
                call_item(path_syscall(1000, "chdir", "/a")),
                call_item(clone3(1000, 1001, THREAD_FLAGS)),
                TraceItem::Process(ProcessEvent::Superseded {
                    leader_pid: 1000,
                    exec_tid: 1001
                }),
                call_item(path_syscall(1001, "chdir", "sub")),
                call_item(proc_syscall(1000, "vfork", vec![], 1001)),
                call_item(path_syscall(1001, "mkdir", "new")),
            ]),
            vec![
                ProgramAction::Read("/a".into()),
                ProgramAction::Read("/a/sub".into()),
                ProgramAction::Create("/a/sub/new".into()),
            ]
        );
    }

    #[test]
    fn calls_after_last_known_exit() {
        // Once every known process exited, the calls of a process of unknown creation are still held
        assert_eq!(
            item_actions([
                call_item(path_syscall(1000, "chdir", "/a")),
                call_item(path_syscall(2000, "chdir", "/b")),
                TraceItem::Process(ProcessEvent::Exit { pid: 1000 }),
                call_item(path_syscall(2000, "mkdir", "new")),
            ]),
            vec![
                ProgramAction::Read("/a".into()),
                ProgramAction::Read("/b".into()),
                ProgramAction::Create("/b/new".into()),
            ]
        );
    }

    #[test]
    fn thread_exec_dirs() {
        // A thread with its own directories executes a program, which goes on with them under its leader's PID
        assert_eq!(
            item_actions([
                call_item(path_syscall(1000, "chdir", "/a")),
                call_item(clone3(1000, 1001, THREAD_FLAGS)),
                call_item(proc_syscall(
                    1001,
                    "unshare",
                    vec![named_symbol("CLONE_FS")],
                    0
                )),
                call_item(path_syscall(1001, "chdir", "sub")),
                TraceItem::Process(ProcessEvent::Superseded {
                    leader_pid: 1000,
                    exec_tid: 1001
                }),
                call_item(path_syscall(1000, "mkdir", "new")),
            ]),
            vec![
                ProgramAction::Read("/a".into()),
                ProgramAction::Read("/a/sub".into()),
                ProgramAction::Create("/a/sub/new".into()),
            ]
        );
    }

    #[test]
    fn calls_of_unknown_creation() {
        // The calls of a process whose creation the trace never shows are summarized last
        assert_eq!(
            actions([
                path_syscall(1000, "chdir", "/a"),
                path_syscall(2000, "mkdir", "x"),
                path_syscall(1000, "mkdir", "y"),
            ]),
            vec![
                ProgramAction::Read("/a".into()),
                ProgramAction::Create("/a/y".into()),
                ProgramAction::Create("/x".into()),
            ]
        );
    }

    #[test]
    fn held_calls_limit() {
        // Past the limit, the calls held for processes of unknown creation are summarized at once
        let held = iter::repeat_with(|| path_syscall(2000, "mkdir", "x")).take(MAX_HELD_ITEMS + 1);
        assert_eq!(
            actions(
                iter::once(path_syscall(1000, "chdir", "/a"))
                    .chain(held)
                    .chain([path_syscall(1000, "mkdir", "y")])
            ),
            vec![
                ProgramAction::Read("/a".into()),
                ProgramAction::Create("/x".into()),
                ProgramAction::Create("/a/y".into()),
            ]
        );
    }

    #[test]
    fn chdir_handler_wrong_arg_type() {
        let handler = SYSCALL_MAP["chdir"];
        let sc = make_syscall("chdir", vec![int_literal(42)], 0);
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::ExpressionTypeMismatch { .. })
        ));
        assert!(actions.is_empty());
    }

    #[test]
    fn chdir_handler_missing_arg() {
        let handler = SYSCALL_MAP["chdir"];
        let sc = make_syscall("chdir", vec![], 0);
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::SyscalllArgIndexOutOfBounds { .. })
        ));
        assert!(actions.is_empty());
    }

    #[test]
    fn sched_setscheduler_handler() {
        for (arg, policy, reset_on_fork) in [
            (named_symbol("SCHED_FIFO"), SchedulingPolicy::Fifo, false),
            (
                named_symbol("SCHED_RR"),
                SchedulingPolicy::RoundRobin,
                false,
            ),
            (named_symbol("SCHED_OTHER"), SchedulingPolicy::Normal, false),
            // Reset-on-fork flag, named by strace 7.0 and later
            (
                binary_or_flags(&["SCHED_RESET_ON_FORK", "SCHED_OTHER"]),
                SchedulingPolicy::Normal,
                true,
            ),
            (
                binary_or_flags(&["SCHED_RESET_ON_FORK", "SCHED_BATCH"]),
                SchedulingPolicy::Batch,
                true,
            ),
            // Reset-on-fork flag, as a number before strace 7.0
            (int_literal(0x4000_0003), SchedulingPolicy::Batch, true),
            // strace 7.0 and later name the policy, earlier versions can print its value
            (named_symbol("SCHED_EXT"), SchedulingPolicy::Ext, false),
            (int_literal(7), SchedulingPolicy::Ext, false),
        ] {
            let sc = make_syscall("sched_setscheduler", vec![int_literal(0), arg], 0);
            assert_eq!(
                actions([sc]),
                [ProgramAction::SetScheduler {
                    policy,
                    reset_on_fork
                }]
            );
        }
    }

    #[test]
    fn sched_setscheduler_handler_unknown_policy() {
        let handler = SYSCALL_MAP["sched_setscheduler"];
        for arg in [
            named_symbol("SCHED_DEADLINE"),
            int_literal(6),
            binary_or_flags(&["SCHED_RESET_ON_FORK", "SCHED_DEADLINE"]),
            int_literal(1 << 32),
        ] {
            let mut sc = make_syscall("sched_setscheduler", vec![int_literal(0), arg], 0);
            sc.ret_val = None;
            let mut actions = vec![];

            let result = handler.handle(&sc, &mut actions, &mut program_state());
            assert!(matches!(
                result,
                Err(HandlerError::ValueInterpretationFailed { .. })
            ));
            assert!(actions.is_empty());
        }
    }

    #[test]
    fn sched_setscheduler_handler_wrong_type() {
        let handler = SYSCALL_MAP["sched_setscheduler"];
        let sc = make_syscall(
            "sched_setscheduler",
            vec![int_literal(0), buf_expr(b"invalid")],
            0,
        );
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::ExpressionTypeMismatch { .. })
        ));
        assert!(actions.is_empty());
    }

    #[test]
    fn signal_own_process() {
        let own = i64::from(unistd::getpid().as_raw());
        for (name, args) in signal_args(own, own) {
            assert_eq!(
                summarize_syscall(own_syscall(name, args)),
                vec![ProgramAction::Syscalls([name.into()].into())]
            );
        }
    }

    #[test]
    fn signal_unknown_thread_kill_other() {
        let own = i64::from(unistd::getpid().as_raw());
        for (name, args) in signal_args(own, NO_SUCH_PID) {
            assert_eq!(
                summarize_syscall(own_syscall(name, args)),
                vec![
                    ProgramAction::KillOther,
                    ProgramAction::Syscalls([name.into()].into()),
                ]
            );
        }
    }

    #[test]
    fn pidfd_signal_unknown_target_kill_other() {
        let own = format!("pid:{}", unistd::getpid());
        for (pidfd, flags) in [
            // Process outside the tracer's PID namespace
            (decoded_fd_expr(3, "anon_inode:[pidfd]"), int_literal(0)),
            // PIDFD_SELF_THREAD
            (int_literal(-10000), int_literal(0)),
            (
                decoded_fd_expr(3, &own),
                named_symbol("PIDFD_SIGNAL_PROCESS_GROUP"),
            ),
            // PIDFD_SIGNAL_PROCESS_GROUP, undecoded by strace < 6.9
            (decoded_fd_expr(3, &own), int_literal(4)),
        ] {
            assert_eq!(
                summarize_syscall(own_syscall(
                    "pidfd_send_signal",
                    vec![pidfd, int_literal(0), named_symbol("NULL"), flags],
                )),
                vec![
                    ProgramAction::KillOther,
                    ProgramAction::Syscalls(["pidfd_send_signal".into()].into()),
                ]
            );
        }
    }

    #[test]
    fn pidfd_signal_own_thread_scopes() {
        let own = format!("pid:{}", unistd::getpid());
        for flags in [
            named_symbol("PIDFD_SIGNAL_THREAD"),
            named_symbol("PIDFD_SIGNAL_THREAD_GROUP"),
            int_literal(1),
            int_literal(2),
        ] {
            assert_eq!(
                summarize_syscall(own_syscall(
                    "pidfd_send_signal",
                    vec![
                        decoded_fd_expr(3, &own),
                        int_literal(0),
                        named_symbol("NULL"),
                        flags
                    ],
                )),
                vec![ProgramAction::Syscalls(["pidfd_send_signal".into()].into())]
            );
        }
    }

    #[test]
    fn kill_handler_wrong_pid_type() {
        let handler = SYSCALL_MAP["kill"];
        let sc = make_syscall(
            "kill",
            vec![buf_expr(b"invalid"), named_symbol("SIGTERM")],
            0,
        );
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::ExpressionTypeMismatch { .. })
        ));
        assert!(actions.is_empty());
    }
}
