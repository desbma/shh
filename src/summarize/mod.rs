//! Summarize a program trace into higher level actions

mod action;
mod by_pid;
mod fd;
mod handlers;
mod syscall_map;

use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    mem,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
    sync::LazyLock,
};

use anyhow::Context as _;
use itertools::Itertools as _;
use nix::libc::pid_t;

#[cfg(all(feature = "nightly", test))]
pub(crate) use self::handlers::tests as handler_tests;
pub(crate) use self::{
    action::{
        ActionIndex, ActivityAddress, LocalPort, NetworkActivity, NetworkActivityKind, PrevActions,
        ProgramAction, REFUSED_SYSCALL_ERRNO, SchedulingPolicy, SocketFamily, SocketType,
    },
    handlers::{PathWalk, traverse_path_within},
};
use self::{by_pid::SharedByPid, fd::ProcessFdTracker, syscall_map::SYSCALL_MAP};
use crate::strace::{
    INJECTED_FAILURES, ProcessEvent, ReturnDetail, Syscall, SyscallName, TraceItem,
};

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
    /// Whether the process of the first handled item was registered
    started: bool,
}

impl HeldItems {
    /// Summarize an item, or hold it while the creation of its process is awaited
    fn handle(
        &mut self,
        item: HeldItem,
        emit: &mut impl FnMut(ProgramAction) -> anyhow::Result<()>,
        state: &mut ProgramState,
    ) -> anyhow::Result<()> {
        if !self.started {
            self.started = true;
            state.thread_groups.insert(item.pid(), item.pid());
        }
        if !state.thread_groups.contains_key(&item.pid()) {
            self.items.push(item);
            if self.items.len() > MAX_HELD_ITEMS {
                self.release(emit, state)?;
            }
            return Ok(());
        }
        match item {
            HeldItem::Call(syscall) => {
                let Some(handler) = SYSCALL_MAP.get(syscall.name.as_str()) else {
                    return Ok(());
                };
                log::trace!("{syscall:?}");
                // The paths of a call resolve from the root set before the call
                let root = state.dirs.get(syscall.pid).root.clone();
                let mut actions = Vec::new();
                handler
                    .handle(&syscall, &mut actions, state)
                    .with_context(|| format!("Failed to summarize syscall {syscall:?}"))?;
                // An access at or below an entry of a kernel object the program may create shares the mount of the
                // directory listing the objects
                let mut paths = actions.iter().filter_map(ProgramAction::accessed_path);
                let same_mounts: Vec<_> = paths
                    .clone()
                    .filter_map(|path| {
                        let dir = kernel_object_dir(path, &root)?;
                        Some(ProgramAction::RequireSameMount(path.to_owned(), dir))
                    })
                    .collect();
                let accessed_entry = paths.any(|path| is_network_namespace_entry(path, &root));
                actions
                    .into_iter()
                    .chain(same_mounts)
                    .chain(accessed_entry.then_some(ProgramAction::AccessNetworkNamespaceEntry))
                    .try_for_each(&mut *emit)?;
                if let Some(pid) = state.spawned.take() {
                    let items: Vec<_> = self.items.extract_if(.., |i| i.pid() == pid).collect();
                    for i in items {
                        self.handle(i, emit, state)?;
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
        emit: &mut impl FnMut(ProgramAction) -> anyhow::Result<()>,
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
            self.handle(item, emit, state)?;
        }
        Ok(())
    }
}

/// Get the path below the procfs of a root, or of the host for a path outside the root
fn strip_procfs_path<'a>(path: &'a Path, root: &Path) -> Option<&'a Path> {
    [root, Path::new("/")]
        .into_iter()
        .find_map(|root| path.strip_prefix(root).ok()?.strip_prefix("proc").ok())
}

/// Get the directory listing kernel objects a program may create, for a path at or below one of its entries, in the
/// pseudo file systems below a root, or the host's for a path outside the root
fn kernel_object_dir(path: &Path, root: &Path) -> Option<PathBuf> {
    /// Directories listing the sysctls or network interfaces of a network namespace, relative to a root
    const NET_DIRS: [&str; 2] = ["proc/sys/net", "sys/class/net"];
    [root, Path::new("/")].into_iter().find_map(|root| {
        let path = path.strip_prefix(root).ok()?;
        let entry = |dir: &Path| path.strip_prefix(dir).ok()?.iter().next();
        let dir = if entry(Path::new("proc"))
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.parse::<pid_t>().is_ok())
        {
            PathBuf::from("proc")
        } else {
            // The network interfaces of a device are listed in its `net` directory
            let device_net = path.strip_prefix("sys/devices").ok().map(|below| {
                let device: PathBuf = below.iter().take_while(|&name| name != "net").collect();
                Path::new("sys/devices").join(device).join("net")
            });
            NET_DIRS
                .into_iter()
                .map(PathBuf::from)
                .chain(device_net)
                .find(|dir| entry(dir).is_some())?
        };
        Some(root.join(dir))
    })
}

/// Tell whether a path is strictly below a directory of network namespace objects, in the pseudo file systems below a
/// root or the host's
fn is_network_namespace_entry(path: &Path, root: &Path) -> bool {
    /// Paths strictly below the directories of network namespace objects, relative to a root
    #[expect(clippy::unwrap_used)]
    static ENTRY_REGEX_BYTES: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        regex::bytes::Regex::new(concat!(
            r"(?s-u)^(?:proc/(?:sys/net|[0-9]+/(?:task/[0-9]+/)?net)",
            r"|sys/(?:class|devices(?:/.+)?)/(?:net|ieee80211|infiniband|macvtap|ipvtap)",
            r"|sys/kernel/sunrpc/[^/]+|sys/fs/nfs)/.",
        ))
        .unwrap()
    });
    [root, Path::new("/")].into_iter().any(|root| {
        path.strip_prefix(root)
            .is_ok_and(|path| ENTRY_REGEX_BYTES.is_match(path.as_os_str().as_bytes()))
    })
}

/// Get the names of the syscalls that have a handler
pub(crate) fn handled_syscall_names() -> HashSet<&'static str> {
    SYSCALL_MAP.keys().copied().collect()
}

/// Tell whether a call is summarized into actions
fn should_handle(sc: &Syscall) -> bool {
    // Strace's `--successful-only` argument would drop failed calls that matter, so select the calls to retain here
    sc.ret_val
        .as_ref()
        .is_none_or(|rv| rv.value().is_some_and(|v| v != -1))
        || matches!(
            (sc.errno(), sc.name.as_str()),
            // Error codes of pending calls, and of calls failing on an existing entry or address
            (
                Some(
                    "EADDRINUSE"
                        | "EAGAIN"
                        | "EEXIST"
                        | "EINPROGRESS"
                        | "ENODATA"
                        | "ENOTEMPTY"
                        | "EWOULDBLOCK"
                ),
                _
            )
            // The call failed with an error that a hidden or read-only path would change:
            // syscalls writing to the directory of an absent entry
            | (
                Some("ENOENT"),
                "rename" | "renameat" | "renameat2" | "rmdir" | "unlink" | "unlinkat"
            )
            // The entry exists, but is not a symlink
            | (Some("EINVAL"), "readlink" | "readlinkat")
            // The entry exists, but its handle exceeds the given size
            | (Some("EOVERFLOW"), "name_to_handle_at")
        )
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

/// Summarize trace items into the distinct actions of the program, each at its first occurrence
///
/// The sink gets each action before the next item is read
pub(crate) fn summarize_with_sink<I, S>(
    items: I,
    mut program_state: ProgramState,
    mut sink: S,
) -> anyhow::Result<Vec<ProgramAction>>
where
    I: IntoIterator<Item = anyhow::Result<TraceItem>>,
    S: FnMut(&ProgramAction) -> anyhow::Result<()>,
{
    let mut actions = Vec::new();
    let mut seen = HashSet::new();
    let mut emit = |action: ProgramAction| {
        if seen.insert(action.clone()) {
            sink(&action)?;
            actions.push(action);
        }
        anyhow::Ok(())
    };
    let mut stats: HashMap<SyscallName, u64> = HashMap::new();
    let mut held = HeldItems::default();
    let mut denied = HashSet::new();
    for item in items {
        let item = item?;
        let failure = match &item {
            TraceItem::Complete(syscall) => syscall.errno().map(|e| (syscall.name.as_str(), e)),
            TraceItem::Name { name, ret_detail } => ret_detail
                .as_ref()
                .and_then(ReturnDetail::errno)
                .map(|e| (name.as_str(), e)),
            TraceItem::Process(_) | TraceItem::CompatAbiSwitch => None,
        };
        if let Some((syscall, _)) = INJECTED_FAILURES.iter().find(|f| Some(**f) == failure) {
            if denied.insert(syscall) {
                log::warn!("Denied syscall {syscall}, the program may fail");
            }
            continue;
        }
        if failure.is_some_and(|(_, errno)| errno == REFUSED_SYSCALL_ERRNO) {
            continue;
        }
        let name = match item {
            TraceItem::Name { name, .. } => Some(name),
            TraceItem::Complete(syscall) if should_handle(&syscall) => {
                let name = syscall.name.clone();
                held.handle(HeldItem::Call(syscall), &mut emit, &mut program_state)?;
                Some(name)
            }
            TraceItem::Complete(syscall) => Some(syscall.name),
            TraceItem::Process(event) => {
                held.handle(HeldItem::Process(event), &mut emit, &mut program_state)?;
                None
            }
            TraceItem::CompatAbiSwitch => {
                emit(ProgramAction::CompatSyscall)?;
                None
            }
        };
        if let Some(name) = name {
            emit(ProgramAction::Syscall(name.clone()))?;
            *stats.entry(name).or_default() += 1;
        }
    }
    held.release(&mut emit, &mut program_state)?;

    // Report stats
    if log::log_enabled!(log::Level::Debug) {
        for (name, count) in stats.iter().sorted_unstable_by_key(|&(name, _)| name) {
            log::debug!("{label:24} {count: >12}", label = format!("{name}:"));
        }
    }

    Ok(actions)
}

/// Summarize trace items without a sink
#[cfg(test)]
pub(crate) fn summarize<I>(items: I, state: ProgramState) -> anyhow::Result<Vec<ProgramAction>>
where
    I: IntoIterator<Item = anyhow::Result<TraceItem>>,
{
    summarize_with_sink(items, state, |_| Ok(()))
}

#[cfg(test)]
pub(crate) fn program_state() -> ProgramState {
    ProgramState::new("/", false)
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, fs};

    use super::*;
    use crate::{
        strace::FdMetadata,
        summarize::handlers::tests::{
            actions, binary_or_flags, buf_expr, call_item, clone3, fd_expr, int_literal,
            item_actions, make_failed_syscall, make_syscall, named_symbol, proc_syscall,
        },
    };

    #[test]
    fn exit_frees_process_state() {
        // An exited process leaves no state behind
        let mut state = program_state();
        let mut held = HeldItems::default();
        let thread_spawn = clone3(2000, 2001, &["CLONE_VM", "CLONE_SIGHAND", "CLONE_THREAD"]);
        for item in [
            HeldItem::Call(Box::new(make_syscall("fork", vec![], 2000))),
            HeldItem::Call(Box::new(thread_spawn)),
            HeldItem::Process(ProcessEvent::Exit { pid: 2001 }),
            HeldItem::Process(ProcessEvent::Exit { pid: 2000 }),
        ] {
            held.handle(item, &mut |_| Ok(()), &mut state).unwrap();
        }
        let mut expected = program_state();
        expected.thread_groups.insert(1000, 1000);
        assert_eq!(state, expected);
    }

    #[test]
    fn other_process_inspection() {
        // A process is outside the trace before its creation and after its exit
        let fork = || call_item(make_syscall("fork", vec![], 2000));
        let exit = TraceItem::Process(ProcessEvent::Exit { pid: 2000 });
        let entry = PathBuf::from("/jail/proc/2000/exe");
        for (events, inspection) in [
            (vec![], ProgramAction::InspectUntracedProcess),
            (vec![fork()], ProgramAction::InspectTracedProcess),
            (vec![fork(), exit], ProgramAction::InspectUntracedProcess),
        ] {
            let chroot = make_syscall("chroot", vec![buf_expr(b"/jail")], 0);
            let readlink = make_syscall("readlink", vec![buf_expr(b"/proc/2000/exe")], 1);
            let items = [call_item(chroot)]
                .into_iter()
                .chain(events)
                .chain([call_item(readlink)]);
            assert_eq!(
                item_actions(items),
                [
                    ProgramAction::Read("/jail".into()),
                    inspection,
                    ProgramAction::Read(entry.clone()),
                    ProgramAction::RequireSameMount(entry.clone(), "/jail/proc".into()),
                ]
            );
        }
    }

    /// Build an `openat` call opening an absolute path for writing
    fn write_open(pid: pid_t, path: &str) -> Syscall {
        let args = vec![
            named_symbol("AT_FDCWD"),
            buf_expr(path.as_bytes()),
            binary_or_flags(&["O_WRONLY", "O_CLOEXEC"]),
        ];
        proc_syscall(pid, "openat", args, 3)
    }

    #[test]
    fn thread_process_entry_same_mount() {
        // A thread opening its own entry gets the entry of its thread group, named by the returned descriptor
        let mut open = write_open(1001, "/proc/self/oom_score_adj");
        open.ret_val.as_mut().unwrap().metadata = Some(Box::new(FdMetadata::Path(
            "/proc/1000/oom_score_adj".into(),
        )));
        let entry = PathBuf::from("/proc/1000/oom_score_adj");
        assert_eq!(
            actions([
                clone3(1000, 1001, &["CLONE_VM", "CLONE_SIGHAND", "CLONE_THREAD"]),
                open,
            ]),
            [
                ProgramAction::Read("/proc/self".into()),
                ProgramAction::Write(entry.clone()),
                ProgramAction::RequireSameMount(entry, "/proc".into()),
            ]
        );
    }

    #[test]
    fn fd_process_entry_same_mount() {
        let entry = PathBuf::from("/proc/1000/comm");
        assert_eq!(
            actions([make_syscall(
                "fchown",
                vec![fd_expr(3, &entry), int_literal(-1), int_literal(-1)],
                0
            )]),
            [
                ProgramAction::SetAttributes(entry.clone()),
                ProgramAction::RequireSameMount(entry, "/proc".into()),
            ]
        );
    }

    #[test]
    fn chroot_process_entry_same_mount() {
        // The process entries of a caller with another root are those of the procfs below its root
        let entry = PathBuf::from("/jail/proc/2000/oom_score_adj");
        assert_eq!(
            actions([
                make_syscall("chroot", vec![buf_expr(b"/jail")], 0),
                write_open(1000, "/proc/2000/oom_score_adj"),
            ]),
            [
                ProgramAction::Read("/jail".into()),
                ProgramAction::InspectUntracedProcess,
                ProgramAction::Write(entry.clone()),
                ProgramAction::RequireSameMount(entry, "/jail/proc".into()),
            ]
        );
    }

    #[test]
    fn chroot_retained_procfs_same_mount() {
        // A procfs descriptor opened before a chroot names entries of the host's procfs
        let open_at = |path: &str| {
            let args = vec![
                fd_expr(3, "/proc"),
                buf_expr(path.as_bytes()),
                binary_or_flags(&["O_WRONLY"]),
            ];
            make_syscall("openat", args, 4)
        };
        let [own, other] =
            ["/proc/1000/oom_score_adj", "/proc/2000/oom_score_adj"].map(PathBuf::from);
        assert_eq!(
            actions([
                make_syscall("chroot", vec![buf_expr(b"/jail")], 0),
                open_at("self/oom_score_adj"),
                open_at("2000/oom_score_adj"),
            ]),
            [
                ProgramAction::Read("/jail".into()),
                ProgramAction::Read("/proc/self".into()),
                ProgramAction::Write(own.clone()),
                ProgramAction::RequireSameMount(own, "/proc".into()),
                ProgramAction::InspectUntracedProcess,
                ProgramAction::Write(other.clone()),
                ProgramAction::RequireSameMount(other, "/proc".into()),
            ]
        );
    }

    #[test]
    fn outside_process_dir_no_same_mount() {
        assert_eq!(
            actions([
                write_open(1000, "/proc/sys/kernel/hostname"),
                make_syscall("lstat", vec![buf_expr(b"/proc/self")], 0),
                make_syscall("fstat", vec![fd_expr(3, "/srv/proc/2000/status")], 0),
            ]),
            [
                ProgramAction::Write("/proc/sys/kernel/hostname".into()),
                ProgramAction::Read("/proc/self".into()),
                ProgramAction::Read("/srv/proc/2000/status".into()),
            ]
        );
    }

    #[test]
    fn remove_absent_proc_entries() {
        let unlink = |path| make_failed_syscall("unlink", vec![buf_expr(path)], "ENOENT");
        assert_eq!(
            actions([
                unlink(b"/proc/missing"),
                unlink(b"/proc/\xff/missing"),
                unlink(b"/proc/1000/missing"),
            ]),
            [
                ProgramAction::RemoveAbsentFrom("/proc".into()),
                ProgramAction::RemoveAbsentFrom(OsStr::from_bytes(b"/proc/\xff").into()),
                ProgramAction::RemoveAbsentFrom("/proc/1000".into()),
                ProgramAction::RequireSameMount("/proc/1000".into(), "/proc".into()),
            ]
        );
    }

    #[test]
    fn chroot_uses_previous_procfs() {
        // The paths of a call changing the root are in the procfs of the previous root
        let thread = PathBuf::from("/jail/proc/1000/task/1000");
        let task = PathBuf::from("/jail/proc/1000/task");
        assert_eq!(
            actions([
                make_syscall("chroot", vec![buf_expr(b"/jail")], 0),
                make_syscall("chroot", vec![buf_expr(b"/proc/thread-self/..")], 0),
            ]),
            [
                ProgramAction::Read("/jail".into()),
                ProgramAction::Read("/jail/proc/thread-self".into()),
                ProgramAction::Read(thread.clone()),
                ProgramAction::Read(task.clone()),
                ProgramAction::RequireSameMount(thread, "/jail/proc".into()),
                ProgramAction::RequireSameMount(task, "/jail/proc".into()),
            ]
        );
    }

    /// Build an `lstat` call on a path
    fn lstat(path: &str) -> Syscall {
        make_syscall("lstat", vec![buf_expr(path.as_bytes())], 0)
    }

    #[test]
    fn net_sysctl_same_mount() {
        let entry = PathBuf::from("/proc/sys/net/ipv4/conf/shh104/forwarding");
        assert_eq!(
            actions([
                write_open(1000, "/proc/sys/net/ipv4/conf/shh104/forwarding"),
                lstat("/proc/sys/net"),
                lstat("/proc/sys/network"),
            ]),
            [
                ProgramAction::Write(entry.clone()),
                ProgramAction::RequireSameMount(entry, "/proc/sys/net".into()),
                ProgramAction::AccessNetworkNamespaceEntry,
                ProgramAction::Read("/proc/sys/net".into()),
                ProgramAction::Read("/proc/sys/network".into()),
            ]
        );
    }

    #[test]
    fn chroot_net_sysctl_same_mount() {
        // The path read before the chroot is below a procfs only once the chroot is done
        let entry = "/jail/proc/sys/net/ipv4/ip_forward";
        assert_eq!(
            actions([
                lstat(entry),
                make_syscall("chroot", vec![buf_expr(b"/jail")], 0),
                lstat("/proc/sys/net/ipv4/ip_forward"),
            ]),
            [
                ProgramAction::Read(entry.into()),
                ProgramAction::Read("/jail".into()),
                ProgramAction::RequireSameMount(entry.into(), "/jail/proc/sys/net".into()),
                ProgramAction::AccessNetworkNamespaceEntry,
            ]
        );
    }

    #[test]
    fn interface_entry_same_mount() {
        let mtu = "/sys/devices/virtual/net/shh104/mtu";
        let link = "/sys/class/net/shh104";
        for (call, access, entry, dir) in [
            (
                write_open(1000, mtu),
                ProgramAction::Write(mtu.into()),
                mtu,
                "/sys/devices/virtual/net",
            ),
            (
                lstat(link),
                ProgramAction::Read(link.into()),
                link,
                "/sys/class/net",
            ),
        ] {
            assert_eq!(
                actions([call]),
                [
                    access,
                    ProgramAction::RequireSameMount(entry.into(), dir.into()),
                    ProgramAction::AccessNetworkNamespaceEntry,
                ]
            );
        }
        assert_eq!(
            actions([
                lstat("/sys/class/net"),
                lstat("/sys/devices/virtual/input/mice"),
            ]),
            [
                ProgramAction::Read("/sys/class/net".into()),
                ProgramAction::Read("/sys/devices/virtual/input/mice".into()),
            ]
        );
    }

    #[test]
    fn device_interface_entry_same_mount() {
        let net = PathBuf::from("/sys/devices/pci0000:00/0000:00:03.0/virtio0/net");
        let mtu = net.join("shh104/mtu");
        assert_eq!(
            actions([
                write_open(1000, mtu.to_str().unwrap()),
                lstat(net.to_str().unwrap()),
            ]),
            [
                ProgramAction::Write(mtu.clone()),
                ProgramAction::RequireSameMount(mtu, net.clone()),
                ProgramAction::AccessNetworkNamespaceEntry,
                ProgramAction::Read(net),
            ]
        );
    }

    #[test]
    fn chroot_interface_entry_same_mount() {
        // A sysfs descriptor opened before a chroot names entries of the host's sysfs
        let open_at = make_syscall(
            "openat",
            vec![
                fd_expr(5, "/sys/devices/virtual/net"),
                buf_expr(b"shh104/mtu"),
                binary_or_flags(&["O_WRONLY"]),
            ],
            4,
        );
        for (open, dir) in [
            (
                write_open(1000, "/sys/devices/virtual/net/shh104/mtu"),
                "/jail/sys/devices/virtual/net",
            ),
            (open_at, "/sys/devices/virtual/net"),
        ] {
            let mtu = Path::new(dir).join("shh104/mtu");
            assert_eq!(
                actions([make_syscall("chroot", vec![buf_expr(b"/jail")], 0), open]),
                [
                    ProgramAction::Read("/jail".into()),
                    ProgramAction::Write(mtu.clone()),
                    ProgramAction::RequireSameMount(mtu, dir.into()),
                    ProgramAction::AccessNetworkNamespaceEntry,
                ]
            );
        }
    }

    #[test]
    fn network_namespace_entry() {
        let read = |path: &str| ProgramAction::Read(path.into());
        for (path, is_entry) in [
            ("/sys/class/ieee80211/phy0", true),
            ("/sys/class/infiniband/mlx5_0", true),
            ("/sys/class/macvtap/tap6", true),
            ("/sys/class/ipvtap/tap7", true),
            (
                "/sys/devices/virtual/mac80211_hwsim/hwsim0/ieee80211/phy0/index",
                true,
            ),
            ("/sys/kernel/sunrpc/rpc-clients/clnt-0/program", true),
            ("/sys/fs/nfs/0:53/shutdown", true),
            ("/sys/kernel/sunrpc/rpc-clients", false),
            ("/sys/fs/nfs", false),
        ] {
            let mut expected = vec![read(path)];
            expected.extend(is_entry.then_some(ProgramAction::AccessNetworkNamespaceEntry));
            assert_eq!(actions([lstat(path)]), expected);
        }
        let in_procfs =
            |path: &str, procfs: &str| ProgramAction::RequireSameMount(path.into(), procfs.into());
        for (path, inspection, is_entry) in [
            ("/proc/1000/net/dev", None, true),
            (
                "/proc/2000/net/dev_snmp6/eth0",
                Some(ProgramAction::InspectUntracedProcess),
                true,
            ),
            ("/proc/1000/task/1000/net/dev", None, true),
            ("/proc/1000/net", None, false),
            ("/proc/1000/status", None, false),
        ] {
            let mut expected = Vec::from_iter(inspection);
            expected.extend([read(path), in_procfs(path, "/proc")]);
            expected.extend(is_entry.then_some(ProgramAction::AccessNetworkNamespaceEntry));
            assert_eq!(actions([lstat(path)]), expected);
        }
        let chroot = || make_syscall("chroot", vec![buf_expr(b"/jail")], 0);
        for (calls, expected) in [
            (
                vec![make_syscall(
                    "fstat",
                    vec![fd_expr(4, "/srv/proc/sys/net/core/somaxconn")],
                    0,
                )],
                vec![read("/srv/proc/sys/net/core/somaxconn")],
            ),
            (
                vec![chroot(), lstat("/proc/1000/net/dev")],
                vec![
                    read("/jail"),
                    read("/jail/proc/1000/net/dev"),
                    in_procfs("/jail/proc/1000/net/dev", "/jail/proc"),
                    ProgramAction::AccessNetworkNamespaceEntry,
                ],
            ),
            // A procfs descriptor opened before the chroot names entries of the host's procfs
            (
                vec![
                    chroot(),
                    make_syscall("fstat", vec![fd_expr(3, "/proc/1000/net/snmp")], 0),
                ],
                vec![
                    read("/jail"),
                    read("/proc/1000/net/snmp"),
                    in_procfs("/proc/1000/net/snmp", "/proc"),
                    ProgramAction::AccessNetworkNamespaceEntry,
                ],
            ),
        ] {
            assert_eq!(actions(calls), expected);
        }
    }

    #[test]
    fn network_namespace_entry_non_utf8() {
        let path = Path::new(OsStr::from_bytes(b"/sys/class/net/\xff"));
        assert!(is_network_namespace_entry(path, Path::new("/")));
    }

    fn failed(name: &str, errno: &str) -> TraceItem {
        TraceItem::Complete(Box::new(make_failed_syscall(name, vec![], errno)))
    }

    #[test]
    fn failed_syscall_names_kept() {
        // Failures no retention rule covers reach no handler, but keep their name unless they failed with EPERM
        let name_only = |Syscall {
                             name, ret_detail, ..
                         }| TraceItem::Name { name, ret_detail };
        let items = [
            failed("connect", "ECONNREFUSED"),
            failed("kill", "EPERM"),
            name_only(make_failed_syscall("access", vec![], "ENOENT")),
            name_only(make_failed_syscall("ptrace", vec![], "EPERM")),
            name_only(make_syscall("sched_yield", vec![], 0)),
        ];
        assert_eq!(
            summarize(items.map(Ok), program_state()).unwrap(),
            ["connect", "access", "sched_yield"].map(|name| ProgramAction::Syscall(name.into()))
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
    fn failure_without_errno_name() {
        let mut sc = make_syscall("rmdir", vec![buf_expr(b"/a")], -1);
        sc.ret_detail = Some(ReturnDetail::Other("(errno 1234)".to_owned()));
        assert_eq!(sc.errno(), None);
        assert!(!should_handle(&sc));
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
                ProgramAction::Syscall("execve".into()),
                ProgramAction::Create("/program-dir".into()),
                ProgramAction::Syscall("mkdir".into()),
                ProgramAction::Exec(other_program),
            ]
        );
    }

    #[test]
    fn compat_abi_switch_recorded() {
        assert_eq!(
            summarize([Ok(TraceItem::CompatAbiSwitch)], program_state()).unwrap(),
            [ProgramAction::CompatSyscall]
        );
    }

    #[test]
    fn distinct_actions_passed_as_read() {
        let received = RefCell::new(Vec::new());
        // Number of actions received when each item is read
        let mut received_counts = Vec::new();
        let items = [
            call_item(lstat("/a")),
            call_item(lstat("/b")),
            TraceItem::CompatAbiSwitch,
            call_item(lstat("/b")),
            TraceItem::CompatAbiSwitch,
            call_item(make_syscall("fstat", vec![fd_expr(3, "/a")], 0)),
        ]
        .into_iter()
        .inspect(|_| received_counts.push(received.borrow().len()));
        let actions = summarize_with_sink(items.map(Ok), program_state(), |action| {
            received.borrow_mut().push(action.clone());
            Ok(())
        })
        .unwrap();
        assert_eq!(received_counts, [0, 2, 3, 4, 4, 4]);
        assert_eq!(received.into_inner(), actions);
        assert_eq!(
            actions,
            [
                ProgramAction::Read("/a".into()),
                ProgramAction::Syscall("lstat".into()),
                ProgramAction::Read("/b".into()),
                ProgramAction::CompatSyscall,
                ProgramAction::Syscall("fstat".into()),
            ]
        );
    }

    #[test]
    fn sink_failure_reported() {
        // The items give 3 actions
        for failed in 1..=3 {
            let items = [call_item(lstat("/a")), TraceItem::CompatAbiSwitch];
            let mut received = 0;
            let res = summarize_with_sink(items.map(Ok), program_state(), |_| {
                received += 1;
                anyhow::ensure!(received != failed);
                Ok(())
            });
            assert!(res.is_err());
        }
    }

    #[test]
    fn pending_syscalls_retained() {
        // Calls interrupted before returning, or failing until retried, are summarized into actions
        let futex = make_failed_syscall("futex", vec![], "EAGAIN");
        let connect = make_failed_syscall("connect", vec![], "EINPROGRESS");
        let mut clock_nanosleep = make_syscall("clock_nanosleep", vec![], 0);
        clock_nanosleep.ret_val = None;
        assert_eq!(
            [futex, connect, clock_nanosleep]
                .each_ref()
                .map(should_handle),
            [true; 3]
        );
    }
}
