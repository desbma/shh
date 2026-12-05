//! Summarize a program trace into higher level actions

mod action;
mod by_pid;
mod fd;
mod handlers;
mod syscall_map;

use std::{
    collections::{HashMap, HashSet},
    mem,
    path::PathBuf,
};

use anyhow::Context as _;
use itertools::Itertools as _;
use nix::libc::pid_t;

pub(crate) use self::{
    action::{
        ActivityAddress, LocalPort, NetworkActivity, NetworkActivityKind, ProgramAction,
        REFUSED_SYSCALL_ERRNO, SchedulingPolicy, SocketFamily, SocketType, split_last_command,
    },
    handlers::{PathWalk, traverse_path_within},
};
use self::{by_pid::SharedByPid, fd::ProcessFdTracker, syscall_map::SYSCALL_MAP};
use crate::strace::{IntegerExpression, ProcessEvent, Syscall, SyscallName, TraceItem};

/// Maximum number of items held for processes whose creation the trace has not shown yet
const MAX_HELD_ITEMS: usize = 10_000;

/// Directories a process resolves paths from
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq))]
pub(crate) struct ProcessDirs {
    pub root: PathBuf,
    /// Working directory
    pub cwd: PathBuf,
}

/// Information that persists between syscalls and that we need to handle
/// Obviously, keeping this to a minimum is a goal
#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq))]
pub(crate) struct ProgramState {
    /// Process fd-table topology and shared socket state
    proc_fd: ProcessFdTracker,
    /// Root and working directories of each process
    dirs: SharedByPid<ProcessDirs>,
    /// Thread group leader of each traced thread, except those whose items are held
    thread_groups: HashMap<pid_t, pid_t>,
    /// System default for `IPV6_V6ONLY` (from net.ipv6.bindv6only sysctl)
    bindv6only_default: bool,
    /// Process created by the last handled call, not yet taken by the summarizer
    spawned: Option<pid_t>,
}

impl ProgramState {
    pub(crate) fn new<P>(cur_dir: P, bindv6only_default: bool) -> Self
    where
        P: Into<PathBuf>,
    {
        Self {
            proc_fd: ProcessFdTracker::default(),
            dirs: SharedByPid::new(ProcessDirs {
                root: PathBuf::from("/"),
                cwd: cur_dir.into(),
            }),
            thread_groups: HashMap::new(),
            bindv6only_default,
            spawned: None,
        }
    }

    /// Get the action of a traced process accessing a process, if outside its thread group
    ///
    /// A `None` target is a process the tracer does not see.
    fn process_inspection(&self, caller: pid_t, target: Option<pid_t>) -> Option<ProgramAction> {
        match target.and_then(|pid| self.thread_groups.get(&pid)) {
            Some(group) if self.thread_groups.get(&caller) == Some(group) => None,
            Some(_) => Some(ProgramAction::InspectTracedProcess),
            None => Some(ProgramAction::InspectUntracedProcess),
        }
    }
}

/// Call or process event of a traced process
enum HeldItem {
    Call(Box<Syscall>),
    Process(ProcessEvent),
}

impl HeldItem {
    /// Get the thread or process whose creation the item waits for
    fn pid(&self) -> pid_t {
        match self {
            Self::Call(syscall) => syscall.pid,
            Self::Process(
                ProcessEvent::Exit { pid } | ProcessEvent::Superseded { exec_tid: pid, .. },
            ) => *pid,
        }
    }
}

/// Items held until the trace shows the creation of their process, or the summarizer stops waiting for it
#[derive(Default)]
struct HeldItems {
    /// Items of the processes whose creation is awaited, in trace order
    items: Vec<HeldItem>,
    /// Whether the process of the first handled item was made known
    started: bool,
}

impl HeldItems {
    /// Summarize an item, or hold it while the creation of its process is awaited
    fn handle(
        &mut self,
        item: HeldItem,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> anyhow::Result<()> {
        if !self.started {
            self.started = true;
            state.thread_groups.insert(item.pid(), item.pid());
        }
        if !state.thread_groups.contains_key(&item.pid()) {
            self.items.push(item);
            if self.items.len() > MAX_HELD_ITEMS {
                self.release(actions, state)?;
            }
            return Ok(());
        }
        match item {
            HeldItem::Call(syscall) => {
                let Some(handler) = SYSCALL_MAP.get(syscall.name.as_str()) else {
                    return Ok(());
                };
                log::trace!("{syscall:?}");
                handler
                    .handle(&syscall, actions, state)
                    .with_context(|| format!("Failed to summarize syscall {syscall:?}"))?;
                if let Some(pid) = state.spawned.take() {
                    let items: Vec<_> = self.items.extract_if(.., |i| i.pid() == pid).collect();
                    for i in items {
                        self.handle(i, actions, state)?;
                    }
                }
            }
            HeldItem::Process(ProcessEvent::Exit { pid }) => {
                state.thread_groups.remove(&pid);
                state.proc_fd.remove_proc(pid);
                state.dirs.remove(pid);
            }
            HeldItem::Process(ProcessEvent::Superseded {
                leader_pid,
                exec_tid,
            }) => {
                state.thread_groups.remove(&exec_tid);
                state.thread_groups.insert(leader_pid, leader_pid);
                state.proc_fd.supersede_proc(leader_pid, exec_tid);
                state.dirs.supersede(leader_pid, exec_tid);
            }
        }
        Ok(())
    }

    /// Summarize every held item, as those of a process of unknown creation
    fn release(
        &mut self,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> anyhow::Result<()> {
        if !self.items.is_empty() {
            log::warn!(
                "Summarizing {count} calls and process events of processes whose creation the trace has not shown",
                count = self.items.len()
            );
        }
        for item in mem::take(&mut self.items) {
            // A process created by an earlier released item keeps its thread group
            state.thread_groups.entry(item.pid()).or_insert(item.pid());
            self.handle(item, actions, state)?;
        }
        Ok(())
    }
}

/// Returns the set of syscall names that have handlers
pub(crate) fn handled_syscall_names() -> HashSet<&'static str> {
    SYSCALL_MAP.keys().copied().collect()
}

/// Tell whether a call is summarized into actions
fn should_handle(sc: &Syscall) -> bool {
    sc.ret_val.as_ref().is_none_or(should_retain_ret_val) || is_path_dependent_failure(sc)
}

/// Tell whether the call failed with an error that a hidden or read-only path would change
fn is_path_dependent_failure(sc: &Syscall) -> bool {
    matches!(
        (sc.errno(), sc.name.as_str()),
        // Syscalls writing to the directory of an absent entry
        (
            Some("ENOENT"),
            "rename" | "renameat" | "renameat2" | "rmdir" | "unlink" | "unlinkat"
        )
        // The entry exists, but is not a symlink
        | (Some("EINVAL"), "readlink" | "readlinkat")
        // The entry exists, but its handle exceeds the given size
        | (Some("EOVERFLOW"), "name_to_handle_at")
    )
}

fn should_retain_ret_val(rv: &IntegerExpression) -> bool {
    // Strace `--successful-only` argument can make us miss interesting stuff,
    // so identify syscalls to retain with our own logic

    /// Error codes of pending calls, and of calls failing on an existing entry or address
    const RETAINED_ERRNOS: [&str; 7] = [
        "EADDRINUSE",
        "EAGAIN",
        "EEXIST",
        "EINPROGRESS",
        "ENODATA",
        "ENOTEMPTY",
        "EWOULDBLOCK",
    ];

    rv.value().is_some_and(|v| v != -1)
        || rv
            .errno()
            .is_some_and(|errno| RETAINED_ERRNOS.contains(&errno))
}

/// Drop the items of the launcher process starting the program, which come before the second successful `execve`
pub(crate) fn skip_launcher<I>(items: I) -> impl Iterator<Item = anyhow::Result<TraceItem>>
where
    I: IntoIterator<Item = anyhow::Result<TraceItem>>,
{
    let mut execs = 0;
    items.into_iter().skip_while(move |item| {
        let Ok(item) = item else {
            return false;
        };
        if matches!(item, TraceItem::Complete(sc) if sc.name == "execve" && sc.is_successful()) {
            execs += 1;
        }
        execs < 2
    })
}

pub(crate) fn summarize<I>(
    items: I,
    mut program_state: ProgramState,
) -> anyhow::Result<Vec<ProgramAction>>
where
    I: IntoIterator<Item = anyhow::Result<TraceItem>>,
{
    let mut actions = Vec::new();
    let mut stats: HashMap<SyscallName, u64> = HashMap::new();
    let mut held = HeldItems::default();
    for item in items {
        let item = item?;
        let errno = match &item {
            TraceItem::Complete(syscall) => syscall.errno(),
            TraceItem::Name { ret_val, .. } => ret_val.as_ref().and_then(IntegerExpression::errno),
            TraceItem::Process(_) | TraceItem::CompatAbiSwitch => None,
        };
        if errno == Some(REFUSED_SYSCALL_ERRNO) {
            continue;
        }
        let name = match item {
            TraceItem::Name { name, .. } => name,
            TraceItem::Complete(syscall) if should_handle(&syscall) => {
                let name = syscall.name.clone();
                held.handle(HeldItem::Call(syscall), &mut actions, &mut program_state)?;
                name
            }
            TraceItem::Complete(syscall) => syscall.name,
            TraceItem::Process(event) => {
                held.handle(HeldItem::Process(event), &mut actions, &mut program_state)?;
                continue;
            }
            TraceItem::CompatAbiSwitch => {
                actions.push(ProgramAction::CompatSyscall);
                continue;
            }
        };
        *stats.entry(name).or_default() += 1;
    }
    held.release(&mut actions, &mut program_state)?;

    // Almost free optimization
    actions.dedup();

    // Report stats
    if log::log_enabled!(log::Level::Debug) {
        for (name, count) in stats.iter().sorted_unstable_by_key(|&(name, _)| name) {
            log::debug!("{label:24} {count: >12}", label = format!("{name}:"));
        }
    }

    // Create single action with the names of counted syscalls
    actions.push(ProgramAction::Syscalls(stats.into_keys().collect()));

    Ok(actions)
}

#[cfg(test)]
pub(crate) fn program_state() -> ProgramState {
    ProgramState::new("/", false)
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::ffi::OsStrExt as _, path::Path};

    use super::*;
    use crate::summarize::handlers::tests::{
        buf_expr, call_item, clone3, item_actions, make_failed_syscall, make_syscall,
    };

    #[test]
    fn exit_frees_process_state() {
        // An exited process leaves no state behind
        let mut actions = Vec::new();
        let mut state = program_state();
        let mut held = HeldItems::default();
        let thread_spawn = clone3(2000, 2001, &["CLONE_VM", "CLONE_SIGHAND", "CLONE_THREAD"]);
        for item in [
            HeldItem::Call(Box::new(make_syscall("fork", vec![], 2000))),
            HeldItem::Call(Box::new(thread_spawn)),
            HeldItem::Process(ProcessEvent::Exit { pid: 2001 }),
            HeldItem::Process(ProcessEvent::Exit { pid: 2000 }),
        ] {
            held.handle(item, &mut actions, &mut state).unwrap();
        }
        let mut expected = program_state();
        expected.thread_groups.insert(1000, 1000);
        assert_eq!(state, expected);
    }

    #[test]
    fn other_process_inspection() {
        // A process is outside the trace before its creation and after its exit
        let readlink = |entry: &str| {
            let path = format!("/proc/2000/{entry}");
            call_item(make_syscall("readlink", vec![buf_expr(path.as_bytes())], 1))
        };
        let actions = item_actions([
            call_item(make_syscall("chroot", vec![buf_expr(b"/jail")], 0)),
            readlink("exe"),
            call_item(make_syscall("fork", vec![], 2000)),
            readlink("cwd"),
            TraceItem::Process(ProcessEvent::Exit { pid: 2000 }),
            readlink("root"),
        ]);
        let entry = |name| ProgramAction::Read(Path::new("/jail/proc/2000").join(name));
        assert_eq!(
            actions,
            [
                ProgramAction::Read("/jail".into()),
                ProgramAction::InspectUntracedProcess,
                entry("exe"),
                ProgramAction::InspectTracedProcess,
                entry("cwd"),
                ProgramAction::InspectUntracedProcess,
                entry("root"),
            ]
        );
    }

    fn failed(name: &str, errno: &str) -> TraceItem {
        TraceItem::Complete(Box::new(make_failed_syscall(name, vec![], errno)))
    }

    #[test]
    fn failed_syscall_names_kept() {
        // Failures no retention rule covers reach no handler, but keep their name unless they failed with EPERM
        let name_only = |Syscall { name, ret_val, .. }| TraceItem::Name { name, ret_val };
        let items = [
            failed("connect", "ECONNREFUSED"),
            failed("kill", "EPERM"),
            name_only(make_failed_syscall("access", vec![], "ENOENT")),
            name_only(make_failed_syscall("ptrace", vec![], "EPERM")),
            name_only(make_syscall("sched_yield", vec![], 0)),
        ];
        assert_eq!(
            summarize(items.map(Ok), program_state()).unwrap(),
            [ProgramAction::Syscalls(
                ["access".into(), "connect".into(), "sched_yield".into()].into()
            )]
        );
    }

    #[test]
    fn failed_syscall_retention() {
        let cases = [
            // Failures on an existing entry or address
            ("rmdir", "ENOTEMPTY", true),
            ("bind", "EADDRINUSE", true),
            ("removexattr", "ENODATA", true),
            // Removals and renames of an absent entry
            ("unlink", "ENOENT", true),
            ("unlinkat", "ENOENT", true),
            ("rmdir", "ENOENT", true),
            ("rename", "ENOENT", true),
            ("renameat", "ENOENT", true),
            ("renameat2", "ENOENT", true),
            // Path queries failing after their lookup
            ("readlink", "EINVAL", true),
            ("readlinkat", "EINVAL", true),
            ("name_to_handle_at", "EOVERFLOW", true),
            // Other calls failing with the same errors, or other errors failing the same calls
            ("mkdir", "ENOENT", false),
            ("stat", "ENOENT", false),
            ("unlink", "EACCES", false),
            ("openat", "EINVAL", false),
            ("openat", "EOVERFLOW", false),
        ];
        assert_eq!(
            cases.map(|(name, errno, _)| (
                name,
                errno,
                should_handle(&make_failed_syscall(name, vec![], errno))
            )),
            cases
        );
    }

    #[test]
    fn launcher_parse_error_kept() {
        let items = [
            Ok(call_item(make_syscall(
                "execve",
                vec![buf_expr(b"/launcher")],
                0,
            ))),
            Err(anyhow::anyhow!("Unparsable line")),
        ];
        assert!(summarize(skip_launcher(items), program_state()).is_err());
    }

    #[test]
    fn launcher_items_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let [program, other_program] = ["program", "other-program"].map(|name| {
            let path = dir.path().join(name);
            fs::write(&path, "").unwrap();
            path
        });
        let exec = |path: &[u8]| call_item(make_syscall("execve", vec![buf_expr(path)], 0));
        let mkdir = |path: &[u8]| call_item(make_syscall("mkdir", vec![buf_expr(path)], 0));
        let items = [
            exec(b"/launcher"),
            mkdir(b"/launcher-dir"),
            call_item(make_failed_syscall(
                "execve",
                vec![buf_expr(b"/missing")],
                "ENOENT",
            )),
            exec(program.as_os_str().as_bytes()),
            mkdir(b"/program-dir"),
            exec(other_program.as_os_str().as_bytes()),
        ];
        assert_eq!(
            summarize(skip_launcher(items.map(Ok)), program_state()).unwrap(),
            [
                ProgramAction::Exec(program),
                ProgramAction::Create("/program-dir".into()),
                ProgramAction::Exec(other_program),
                ProgramAction::Syscalls(["execve".into(), "mkdir".into()].into()),
            ]
        );
    }

    #[test]
    fn compat_abi_switch_recorded() {
        assert_eq!(
            summarize([Ok(TraceItem::CompatAbiSwitch)], program_state()).unwrap(),
            [
                ProgramAction::CompatSyscall,
                ProgramAction::Syscalls(HashSet::new())
            ]
        );
    }

    #[test]
    fn pending_syscalls_retained() {
        // Calls interrupted before returning, or failing until retried, are summarized into actions
        let futex = make_failed_syscall("futex", vec![], "EAGAIN");
        let mut clock_nanosleep = make_syscall("clock_nanosleep", vec![], 0);
        clock_nanosleep.ret_val = None;
        assert_eq!(
            [futex, clock_nanosleep].each_ref().map(should_handle),
            [true; 2]
        );
    }
}
