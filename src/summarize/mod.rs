//! Summarize program syscalls into higher level action

use std::{
    collections::{HashMap, HashSet},
    mem,
    path::PathBuf,
    str,
};

use anyhow::Context as _;
use itertools::Itertools as _;
use nix::libc::pid_t;

use crate::strace::{IntegerExpression, Syscall, SyscallItem, SyscallName};

mod action;
mod dirs;
mod fd;
mod handlers;
mod syscall_map;

pub(crate) use action::{
    ActivityAddress, LocalPort, NetworkActivity, NetworkActivityKind, ProgramAction, SocketFamily,
    SocketType, split_last_command,
};
use dirs::{ProcessDirs, ProcessDirsTracker};
use fd::ProcessFdTracker;
pub(crate) use handlers::{PathWalk, traverse_path_within};
use syscall_map::SYSCALL_MAP;

/// Maximum number of calls held for processes whose creation the trace has not shown yet
const MAX_HELD_CALLS: usize = 10_000;

/// Information that persists between syscalls and that we need to handle
/// Obviously, keeping this to a minimum is a goal
#[derive(Debug)]
pub(crate) struct ProgramState {
    /// Process fd-table topology and shared socket state
    proc_fd: ProcessFdTracker,
    /// Root and working directories of each process
    dirs: ProcessDirsTracker,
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
            dirs: ProcessDirsTracker::new(ProcessDirs {
                root: PathBuf::from("/"),
                cwd: cur_dir.into(),
            }),
            bindv6only_default,
            spawned: None,
        }
    }
}

/// Calls held until the trace shows the creation of their process, or the summarizer stops waiting for it
#[derive(Default)]
struct HeldCalls {
    /// Processes whose calls are summarized as they come
    known_pids: HashSet<pid_t>,
    /// Calls of the other processes, in trace order
    calls: Vec<Syscall>,
}

impl HeldCalls {
    /// Summarize a call, or hold it while the creation of its process is awaited
    fn handle(
        &mut self,
        syscall: Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> anyhow::Result<()> {
        if self.known_pids.is_empty() {
            self.known_pids.insert(syscall.pid);
        }
        let Some(handler) = SYSCALL_MAP.get(syscall.name.as_str()) else {
            return Ok(());
        };
        if !self.known_pids.contains(&syscall.pid) {
            self.calls.push(syscall);
            if self.calls.len() > MAX_HELD_CALLS {
                self.release(actions, state)?;
            }
            return Ok(());
        }
        log::trace!("{syscall:?}");
        handler
            .handle(&syscall, actions, state)
            .with_context(|| format!("Failed to summarize syscall {syscall:?}"))?;
        if let Some(pid) = state.spawned.take() {
            self.known_pids.insert(pid);
            let calls: Vec<_> = self.calls.extract_if(.., |sc| sc.pid == pid).collect();
            for sc in calls {
                self.handle(sc, actions, state)?;
            }
        }
        Ok(())
    }

    /// Summarize every held call, as made by a process of unknown creation
    fn release(
        &mut self,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> anyhow::Result<()> {
        if !self.calls.is_empty() {
            log::warn!(
                "Summarizing {count} calls of processes whose creation the trace has not shown",
                count = self.calls.len()
            );
        }
        for syscall in mem::take(&mut self.calls) {
            self.known_pids.insert(syscall.pid);
            self.handle(syscall, actions, state)?;
        }
        Ok(())
    }
}

/// Returns the set of syscall names that have handlers
pub(crate) fn handled_syscall_names() -> HashSet<&'static str> {
    SYSCALL_MAP.keys().copied().collect()
}

/// Tell whether a call is summarized
fn should_retain(item: &SyscallItem) -> bool {
    match item {
        SyscallItem::Complete(sc) => {
            sc.ret_val.as_ref().is_none_or(should_retain_ret_val) || is_path_dependent_failure(sc)
        }
        SyscallItem::Name { ret_val, .. } => ret_val.as_ref().is_none_or(should_retain_ret_val),
    }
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
            .metadata
            .as_ref()
            .and_then(|m| str::from_utf8(m).ok())
            .is_some_and(|m| RETAINED_ERRNOS.iter().any(|e| m.starts_with(e)))
}

pub(crate) fn summarize<I>(
    syscalls: I,
    mut program_state: ProgramState,
) -> anyhow::Result<Vec<ProgramAction>>
where
    I: IntoIterator<Item = anyhow::Result<SyscallItem>>,
{
    let mut actions = Vec::new();
    let mut stats: HashMap<SyscallName, u64> = HashMap::new();
    let mut held = HeldCalls::default();
    for item in syscalls {
        let item = item?;
        if !should_retain(&item) {
            continue;
        }
        let name = match item {
            SyscallItem::Name { name, .. } => name,
            SyscallItem::Complete(syscall) => {
                let name = syscall.name.clone();
                held.handle(*syscall, &mut actions, &mut program_state)?;
                name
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

    // Create single action with the names of retained syscalls
    actions.push(ProgramAction::Syscalls(stats.into_keys().collect()));

    Ok(actions)
}

#[cfg(test)]
pub(crate) fn program_state() -> ProgramState {
    ProgramState::new("/", false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::summarize::handlers::tests::{make_failed_syscall, make_syscall};

    fn failed(name: &str, errno: &str) -> SyscallItem {
        SyscallItem::Complete(Box::new(make_failed_syscall(name, vec![], errno)))
    }

    #[test]
    fn failed_syscalls_dropped() {
        // Failures no retention rule covers are dropped, handled or not, unlike successful calls
        let access = make_failed_syscall("access", vec![], "ENOENT");
        let sched_yield = make_syscall("sched_yield", vec![], 0);
        let items = [
            failed("connect", "ECONNREFUSED"),
            SyscallItem::Name {
                name: access.name,
                ret_val: access.ret_val,
            },
            SyscallItem::Name {
                name: sched_yield.name,
                ret_val: sched_yield.ret_val,
            },
        ];
        assert_eq!(
            summarize(items.map(Ok), program_state()).unwrap(),
            [ProgramAction::Syscalls(["sched_yield".into()].into())]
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
            cases.map(|(name, errno, _)| (name, errno, should_retain(&failed(name, errno)))),
            cases
        );
    }

    #[test]
    fn pending_syscalls_retained() {
        // Calls interrupted before returning, or failing until retried, are kept, handled or not
        let futex = make_failed_syscall("futex", vec![], "EAGAIN");
        let mut clock_nanosleep = make_syscall("clock_nanosleep", vec![], 0);
        clock_nanosleep.ret_val = None;
        let items = [
            SyscallItem::Name {
                name: futex.name.clone(),
                ret_val: futex.ret_val,
            },
            SyscallItem::Name {
                name: futex.name,
                ret_val: None,
            },
            SyscallItem::Complete(Box::new(clock_nanosleep)),
        ];
        assert_eq!(items.each_ref().map(should_retain), [true; 3]);
    }
}
