//! Program runtime actions

use std::{
    collections::{BTreeSet, HashMap},
    convert::Infallible,
    net::IpAddr,
    num::NonZeroU16,
    path::{Path, PathBuf},
    str::FromStr,
};

use crate::strace::SyscallName;

/// Error of a syscall the kernel refuses to its caller
pub(crate) const REFUSED_SYSCALL_ERRNO: &str = "EPERM";

/// A high level program runtime action, which does *not* map 1-1 with a syscall
#[derive(Debug, Clone, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum ProgramAction {
    /// Register for a signal on console keyboard requests
    AcceptKeyboardSignal,
    /// Access a network namespace object's entry in a pseudo file system
    AccessNetworkNamespaceEntry,
    /// Advise the kernel on how a process outside the caller's thread group uses its memory
    AdviseOnOtherProcessMemory,
    /// Bind a Unix socket to a path, excluding the creation of its entry
    BindUnixSocket(PathBuf),
    /// Start of a service command, before its actions
    CommandStart,
    /// Make a syscall through a compat ABI, like 32-bit x86 on `x86_64`
    CompatSyscall,
    /// Set the time or parameters of a clock or pulse-per-second source
    ControlClock,
    /// Control a virtual console
    ControlVirtualConsole,
    /// Create a path, or an unnamed file in the directory it names
    Create(PathBuf),
    /// Exec a path
    Exec(PathBuf),
    /// Exec a file that may grant privileges
    ExecGrantingPrivileges(PathBuf),
    /// Act on the host's mount namespace
    HostMountNamespace,
    /// Request memory backed by huge pages
    HugePageMemoryMapping,
    /// Access resources of a traced process outside the caller's thread group
    InspectTracedProcess,
    /// Access resources of a process outside the trace
    InspectUntracedProcess,
    /// Start of a service instance, before its commands
    InstanceStart,
    /// Join a user namespace, or a namespace of unknown type
    JoinUserNamespace,
    /// Send a signal requiring `CAP_KILL` to another process
    KillOther,
    /// Lock memory mapping
    LockMemoryMapping,
    /// Set execute permission on an existing memory mapping, or attach a shared memory segment with it
    MakeMemoryExecutable,
    /// Create special files
    MknodSpecial,
    /// Network (socket) activity
    NetworkActivity(Box<NetworkActivity>),
    /// Make a directory the root of a mount namespace
    PivotRoot(PathBuf),
    /// Access a path (open, stat, read...)
    Read(PathBuf),
    /// Remove a path
    Remove(PathBuf),
    /// Remove or move an entry of a directory, failing on its absence
    RemoveAbsentFrom(PathBuf),
    /// Require a capability in a capability set of the process
    RequestCapability(capctl::Cap),
    /// Path requiring no mount at or below it
    RequireNoMountWithin(PathBuf),
    /// Paths required to share a mount
    RequireSameMount(PathBuf, PathBuf),
    /// Set privileged timer alarm
    SetAlarm,
    /// Change the metadata of a path
    SetAttributes(PathBuf),
    /// Set the scheduling policy of a thread
    SetScheduler {
        policy: SchedulingPolicy,
        reset_on_fork: bool,
    },
    /// Names of the syscalls counted during summarization
    Syscalls(BTreeSet<SyscallName>),
    /// Inhibit suspend
    Wakeup,
    /// Open a path not known to be a device, FIFO or socket for writing, truncate it, or check write access to it
    Write(PathBuf),
    /// Create a memory mapping both writable and executable
    WriteExecuteMemoryMapping,
    /// Open a device, FIFO or socket for writing, or check write access to it
    WriteSpecial(PathBuf),
}

impl ProgramAction {
    /// Get the path the action accesses, if any
    pub(crate) fn accessed_path(&self) -> Option<&Path> {
        match self {
            Self::Read(p)
            | Self::Write(p)
            | Self::WriteSpecial(p)
            | Self::SetAttributes(p)
            | Self::Exec(p)
            | Self::Create(p)
            | Self::Remove(p)
            | Self::RemoveAbsentFrom(p)
            | Self::PivotRoot(p) => Some(p),
            _ => None,
        }
    }
}

/// Network (socket) activity
#[derive(Debug, Clone, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct NetworkActivity {
    pub af: SocketFamily,
    pub socket_type: SocketType,
    pub kind: NetworkActivityKind,
    /// Local port a bind names
    pub local_port: Option<LocalPort>,
    // Source or destination address
    pub address: ActivityAddress,
}

/// Local port a bind asks for
#[derive(Debug, Clone, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum LocalPort {
    Fixed(NonZeroU16),
    /// Any free port, picked by the kernel
    KernelPicked,
}

/// Address of a network activity
#[derive(Debug, Clone, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum ActivityAddress {
    Ip(IpAddr),
    /// No IP address applies to the activity
    None,
    /// Peer address the trace does not show
    Unknown,
}

/// Socket activity
#[derive(Debug, Clone, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum NetworkActivityKind {
    Accept,
    Bind,
    Connect,
    SendRecv,
    SocketCreation,
}

impl NetworkActivityKind {
    /// All kinds with at least one address
    pub(crate) const ADDRESSED: [Self; 4] = [
        NetworkActivityKind::Bind,
        NetworkActivityKind::Connect,
        NetworkActivityKind::Accept,
        NetworkActivityKind::SendRecv,
    ];

    /// Get kind from syscall name, panic if it fails
    pub(super) fn from_sc_name(sc: &str) -> Self {
        match sc {
            "socket" => NetworkActivityKind::SocketCreation,
            "bind" => NetworkActivityKind::Bind,
            "connect" => NetworkActivityKind::Connect,
            "accept" | "accept4" => NetworkActivityKind::Accept,
            "sendto" | "recvfrom" | "sendmsg" | "recvmsg" | "sendmmsg" | "recvmmsg"
            | "recvmmsg_time64" | "read" | "readv" | "preadv2" | "recv" | "splice" | "sendfile"
            | "sendfile64" => NetworkActivityKind::SendRecv,
            _ => unreachable!("{:?}", sc),
        }
    }
}

/// Kernel scheduling policy
#[derive(Debug, Clone, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum SchedulingPolicy {
    Batch,
    Ext,
    Fifo,
    Idle,
    Normal,
    RoundRobin,
}

#[derive(Debug, Clone, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum SocketFamily {
    Ipv4,
    Ipv6,
    Other(String),
}

impl FromStr for SocketFamily {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "AF_INET" => Ok(Self::Ipv4),
            "AF_INET6" => Ok(Self::Ipv6),
            _ => Ok(Self::Other(s.to_owned())),
        }
    }
}

#[derive(Debug, Clone, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
#[expect(clippy::arbitrary_source_item_ordering)]
pub(crate) enum SocketType {
    Datagram,
    Stream,
    Other(String),
}

impl FromStr for SocketType {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "SOCK_STREAM" => Ok(Self::Stream),
            "SOCK_DGRAM" => Ok(Self::Datagram),
            _ => Ok(Self::Other(s.to_owned())),
        }
    }
}

/// Program actions, with the position of the first creation of each path
pub(crate) struct ActionIndex<'a> {
    actions: &'a [ProgramAction],
    first_creations: HashMap<&'a Path, usize>,
}

impl<'a> ActionIndex<'a> {
    pub(crate) fn new(actions: &'a [ProgramAction]) -> Self {
        let mut first_creations = HashMap::new();
        for (position, action) in actions.iter().enumerate() {
            if let ProgramAction::Create(path) = action {
                first_creations.entry(path.as_path()).or_insert(position);
            }
        }
        Self {
            actions,
            first_creations,
        }
    }

    /// Get all the actions
    pub(crate) fn actions(&self) -> &'a [ProgramAction] {
        self.actions
    }

    /// Iterate over the actions, each with the actions before it
    pub(crate) fn iter_with_prev(
        &self,
    ) -> impl Iterator<Item = (&'a ProgramAction, PrevActions<'_>)> {
        let mut command_start = 0;
        let mut instance_start = 0;
        self.actions
            .iter()
            .enumerate()
            .map(move |(position, action)| {
                let prev_actions = PrevActions {
                    command_start,
                    index: self,
                    instance_start,
                    position,
                };
                match action {
                    ProgramAction::CommandStart => command_start = position,
                    ProgramAction::InstanceStart => instance_start = position,
                    _ => (),
                }
                (action, prev_actions)
            })
    }
}

/// Actions before a position
#[derive(Clone, Copy)]
pub(crate) struct PrevActions<'a> {
    command_start: usize,
    index: &'a ActionIndex<'a>,
    instance_start: usize,
    position: usize,
}

impl<'a> PrevActions<'a> {
    /// Get the position of the last command start, or 0 if absent
    pub(crate) fn command_start(self) -> usize {
        self.command_start
    }

    /// Get the position of the last instance start, or 0 if absent
    pub(crate) fn instance_start(self) -> usize {
        self.instance_start
    }

    /// Get the position of the first creation of a path, if any
    pub(crate) fn first_creation(self, path: &Path) -> Option<usize> {
        self.index
            .first_creations
            .get(path)
            .copied()
            .filter(|p| *p < self.position)
    }

    /// Get the actions from the last command start on
    pub(crate) fn command_actions(self) -> &'a [ProgramAction] {
        let (actions, _) = self.index.actions.split_at(self.position);
        let (_, command_actions) = actions.split_at(self.command_start);
        command_actions
    }
}
