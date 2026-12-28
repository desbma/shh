//! Systemd option model

mod path_merge;
mod specs;

use std::{
    collections::HashSet,
    fmt,
    io::{self, Write},
    iter,
    net::IpAddr,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
    slice,
};

use itertools::{Either, Itertools as _};

pub(crate) use self::path_merge::merge_option_paths;
use crate::{
    cl::HardeningOptions,
    summarize::{
        ActivityAddress, LocalPort, NetworkActivity, NetworkActivityKind, PathWalk, ProgramAction,
        SchedulingPolicy, SocketFamily, SocketType, split_last_command, traverse_path_within,
    },
    sysctl,
    systemd::{
        self, KernelVersion, SystemdVersion, config::raw_words, options::specs::OPTION_SPECS,
    },
};

/// Paths `ProtectSystem=yes` puts a read-only entry on
const PROTECT_SYSTEM_PATHS: [&str; 7] =
    ["/usr", "/boot", "/efi", "/lib", "/lib64", "/bin", "/sbin"];
/// Path `ProtectSystem=full` adds to them
const PROTECT_SYSTEM_FULL_PATH: &str = "/etc";
/// Paths `ProtectHome=` mounts
const PROTECT_HOME_PATHS: [&str; 3] = ["/home", "/root", "/run/user"];
/// Mount points of the kernel API file systems
const API_VFS_PATHS: [&str; 3] = ["/dev", "/proc", "/sys"];
/// Prefix of a path ignored if missing
const IGNORE_MISSING_PREFIX: &str = "-";

// Syscall groups generated at build time
include!(concat!(env!("OUT_DIR"), "/systemd_syscall_groups.rs"));

/// Name of an option an updater can generate, and check of its value
pub(crate) type DynamicOption = (&'static str, fn(&str) -> bool);

/// Callbacks making an option compatible with the profiled commands
pub(crate) trait OptionUpdater: fmt::Debug {
    /// Widen a single effect into one compatible with an action, or return `None` if impossible
    fn effect(
        &self,
        cur_effect: &OptionValueEffect,
        action: &ProgramAction,
        prev_actions: &[ProgramAction],
    ) -> Option<OptionValueEffect>;

    /// Widen a single effect into one keeping a host path visible, or return `None` if impossible
    fn kept_path_effect(
        &self,
        _cur_effect: &OptionValueEffect,
        _path: &Path,
    ) -> Option<OptionValueEffect> {
        None
    }

    /// Generate the options of a single effect
    fn options(&self, effect: &OptionValueEffect) -> Vec<OptionWithValue>;

    /// List the options the updater can generate besides the described one
    fn dynamic_options(&self) -> &'static [DynamicOption];
}

/// Systemd option with its possible values, and their effect
#[derive(Debug)]
pub(crate) struct OptionDescription {
    pub name: &'static str,
    pub possible_values: Vec<OptionValueDescription>,
    pub updater: Option<&'static dyn OptionUpdater>,
    /// Whether the option reaches the commands run without sandboxing, beyond the effects reaching every command
    pub reaches_unsandboxed_commands: bool,
    /// Option the service manager needs to enforce this one
    pub required_option: Option<OptionWithValue>,
}

impl OptionDescription {
    /// Describe an option with a single value, with no updater, applying to every command
    pub(crate) fn single(
        name: &'static str,
        value: OptionValue,
        effect: OptionValueEffect,
    ) -> Self {
        Self {
            name,
            possible_values: vec![OptionValueDescription {
                value,
                desc: OptionEffect::simple(effect),
            }],
            updater: None,
            reaches_unsandboxed_commands: true,
            required_option: None,
        }
    }

    /// Describe an option whose only value is `true`, with no updater, applying to every command
    pub(crate) fn boolean(name: &'static str, effect: OptionValueEffect) -> Self {
        Self::single(name, OptionValue::Boolean(true), effect)
    }

    /// Mark the option as sparing the commands run without sandboxing
    pub(crate) fn sparing_unsandboxed_commands(self) -> Self {
        Self {
            reaches_unsandboxed_commands: false,
            ..self
        }
    }

    pub(crate) fn write_markdown<W>(&self, w: &mut W) -> io::Result<()>
    where
        W: Write,
    {
        const MARKDOWN_IDENT: &str = "  ";
        writeln!(
            w,
            "- [`{}`](https://www.freedesktop.org/software/systemd/man/latest/systemd.directives.html#{}=)\n",
            self.name, self.name
        )?;
        for opt_val in &self.possible_values {
            match &opt_val.value {
                OptionValue::Boolean(v) => {
                    writeln!(
                        w,
                        "{}- `{}`",
                        MARKDOWN_IDENT,
                        if *v { "true" } else { "false" }
                    )?;
                }
                OptionValue::String(v) => writeln!(w, "{MARKDOWN_IDENT}- `{v}`")?,
                OptionValue::List(list) => {
                    writeln!(
                        w,
                        "{}- *dynamic {}{}*",
                        MARKDOWN_IDENT,
                        if list.paths.is_some() { "path " } else { "" },
                        match list.mode {
                            ListMode::BlackList => "blacklisting",
                            ListMode::WhiteList => "whitelisting",
                        }
                    )?;
                    break;
                }
            }
        }
        if let Some(updater) = &self.updater {
            let mut first = true;
            for (new_opt_name, _) in updater.dynamic_options() {
                if first {
                    writeln!(
                        w,
                        "{MARKDOWN_IDENT}- to support this option, other options may be dynamically enabled:",
                    )?;
                    first = false;
                }
                writeln!(
                    w,
                    "{MARKDOWN_IDENT}{MARKDOWN_IDENT}- [`{new_opt_name}`](https://www.freedesktop.org/software/systemd/man/latest/systemd.directives.html#{new_opt_name}=)"
                )?;
            }
        }
        writeln!(w)
    }
}

impl fmt::Display for OptionDescription {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.name.fmt(f)
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub(crate) enum ListMode {
    BlackList,
    WhiteList,
}

/// Systemd option value
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub(crate) enum OptionValue {
    Boolean(bool), // In most cases we only model the 'true' value, because false is no-op and the default
    List(Box<ListOptionValue>),
    String(String), // enum-like, or free string
}

/// Mount an option gives the paths of its list
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
#[expect(clippy::arbitrary_source_item_ordering)]
pub(crate) enum PathMount {
    ReadOnly,
    Writable,
    /// Neither read-only nor writable
    Other,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub(crate) struct ListOptionValue {
    pub values: Vec<String>,
    pub value_if_empty: Option<&'static str>,
    pub option_prefix: &'static str,
    pub elem_prefix: &'static str,
    pub elem_suffix: &'static str,
    pub repeat_option: bool,
    pub mode: ListMode,
    /// Mount given to the values, if they are paths
    pub paths: Option<PathMount>,
}

impl OptionValue {
    /// Build a list of paths, each ignored if missing
    pub(crate) fn path_list(values: Vec<String>, mode: ListMode, mount: PathMount) -> Self {
        Self::List(Box::new(ListOptionValue {
            values,
            value_if_empty: None,
            option_prefix: "",
            elem_prefix: IGNORE_MISSING_PREFIX,
            elem_suffix: "",
            repeat_option: false,
            mode,
            paths: Some(mount),
        }))
    }
}

impl ListOptionValue {
    /// Check whether an option value holds only elements of this list, or only paths if it is a path list
    fn can_generate(&self, value: &str) -> bool {
        if self.value_if_empty == Some(value) {
            return true;
        }
        let Some(elems) = value.strip_prefix(self.option_prefix) else {
            return false;
        };
        if self.paths.is_some() {
            return parse_path_list(elems, self.elem_prefix, self.elem_suffix).is_some();
        }
        !(self.repeat_option && elems.contains(' '))
            && elems.split(' ').all(|elem| {
                elem.strip_prefix(self.elem_prefix)
                    .and_then(|elem| elem.strip_suffix(self.elem_suffix))
                    .is_some_and(|elem| self.values.iter().any(|v| v == elem))
            })
    }
}

/// A systemd option value and its effects
#[derive(Debug)]
pub(crate) struct OptionValueDescription {
    pub value: OptionValue,
    pub desc: OptionEffect,
}

/// The effects a systemd option has if enabled
#[derive(Debug, Clone)]
#[expect(clippy::arbitrary_source_item_ordering, clippy::large_enum_variant)]
pub(crate) enum OptionEffect {
    /// Option has several mutually exclusive possible values
    Simple {
        effect: OptionValueEffect,
        /// Host paths the service manager fails to start the unit without
        required_paths: Vec<PathBuf>,
    },
    /// Option has several possible values, that can be combined to stack effects
    Cumulative(Vec<OptionValueEffect>),
}

impl OptionEffect {
    /// Describe a value of a mutually exclusive option requiring no host path
    pub(crate) fn simple(effect: OptionValueEffect) -> Self {
        Self::Simple {
            effect,
            required_paths: vec![],
        }
    }
}

/// Base path a mount effect applies to, and the subtrees it skips
#[derive(Debug, Clone)]
pub(crate) struct MountedSubtree {
    pub base: PathBuf,
    /// Skipped subtrees mounted over the base
    pub exceptions: Vec<PathBuf>,
    /// Skipped subtrees left on the base mount
    pub unmounted_exceptions: Vec<PathBuf>,
}

impl MountedSubtree {
    pub(crate) fn base<P>(base: P) -> Self
    where
        P: Into<PathBuf>,
    {
        Self {
            base: base.into(),
            exceptions: vec![],
            unmounted_exceptions: vec![],
        }
    }

    pub(crate) fn matches(&self, path: &Path) -> bool {
        assert!(path.is_absolute(), "{path:?}");
        path.starts_with(&self.base)
            && !self
                .exceptions
                .iter()
                .chain(&self.unmounted_exceptions)
                .any(|e| path.starts_with(e))
    }

    /// Build a copy with one more exception
    pub(crate) fn with_exception(&self, path: PathBuf) -> Self {
        let mut updated = self.clone();
        // Exceptions below the new one are redundant
        updated.exceptions.retain(|e| !e.starts_with(&path));
        updated.exceptions.push(path);
        updated
    }
}

/// Paths a denial applies to
#[derive(Debug, Clone)]
pub(crate) enum PathDescription {
    /// A path and the paths below it
    Fixed(PathBuf),
    Pattern(regex::bytes::Regex),
}

impl PathDescription {
    pub(crate) fn fixed<P>(path: P) -> Self
    where
        P: Into<PathBuf>,
    {
        Self::Fixed(path.into())
    }

    pub(crate) fn pattern(pattern: &'static str) -> Self {
        #[expect(clippy::unwrap_used)]
        Self::Pattern(regex::bytes::Regex::new(pattern).unwrap())
    }

    pub(crate) fn matches(&self, path: &Path) -> bool {
        assert!(path.is_absolute(), "{path:?}");
        match self {
            PathDescription::Fixed(fixed) => path.starts_with(fixed),
            PathDescription::Pattern(r) => r.is_match(path.as_os_str().as_bytes()),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct EmptyPathDescription {
    /// Base path
    pub base: PathBuf,
    /// Whether base path is read only
    pub base_ro: bool,
    /// Read only paths below base
    pub exceptions_ro: Vec<PathBuf>,
    /// Read/write paths below base
    pub exceptions_rw: Vec<PathBuf>,
    /// Whether the commands of a service share the content of the base
    pub shared: bool,
}

impl EmptyPathDescription {
    pub(crate) fn base<P>(base: P) -> Self
    where
        P: Into<PathBuf>,
    {
        Self {
            base: base.into(),
            base_ro: false,
            exceptions_ro: vec![],
            exceptions_rw: vec![],
            shared: false,
        }
    }

    pub(crate) fn base_ro<P>(base: P) -> Self
    where
        P: Into<PathBuf>,
    {
        Self {
            base_ro: true,
            ..Self::base(base)
        }
    }

    /// Check whether a path is at or below the base, outside every exception
    pub(crate) fn covers_for_read(&self, path: &Path) -> bool {
        self.covers_for_write(path) && !self.exceptions_ro.iter().any(|e| path.starts_with(e))
    }

    /// Check whether a path is at or below the base, outside the writable exceptions
    pub(crate) fn covers_for_write(&self, path: &Path) -> bool {
        assert!(path.is_absolute(), "{path:?}");
        path.starts_with(&self.base) && !self.exceptions_rw.iter().any(|e| path.starts_with(e))
    }

    /// Iterate over the read-only and writable exceptions
    pub(crate) fn exceptions(&self) -> impl Iterator<Item = &PathBuf> {
        self.exceptions_ro.iter().chain(&self.exceptions_rw)
    }
}

/// Network activity a denial applies to
#[derive(Debug, Clone)]
pub(crate) struct NetworkDenial {
    pub af: SetSpecifier<SocketFamily>,
    pub socket_type: SetSpecifier<SocketType>,
    pub kind: SetSpecifier<NetworkActivityKind>,
    pub local_port: SetSpecifier<LocalPort>,
    pub address: SetSpecifier<IpAddr>,
}

impl NetworkDenial {
    /// Check whether the denial applies to an activity, never to a bind naming no port nor to an
    /// `ActivityAddress::None` activity other than socket creation
    fn denies(&self, activity: &NetworkActivity) -> bool {
        self.af.contains(&activity.af)
            && self.socket_type.contains(&activity.socket_type)
            && self.kind.contains(&activity.kind)
            && (activity.kind != NetworkActivityKind::Bind
                || activity
                    .local_port
                    .as_ref()
                    .is_some_and(|port| self.local_port.contains(port)))
            && (activity.kind == NetworkActivityKind::SocketCreation
                || match &activity.address {
                    ActivityAddress::None => false,
                    ActivityAddress::Unknown => !matches!(self.address, SetSpecifier::None),
                    ActivityAddress::Ip(address) => self.address.contains(address),
                })
    }
}

/// Values a network denial applies to
#[derive(Debug, Clone)]
#[expect(clippy::arbitrary_source_item_ordering)]
pub(crate) enum SetSpecifier<T> {
    None,
    One(T),
    Some(Vec<T>),
    AllExcept(Vec<T>),
    All,
}

impl<T: Eq + Clone> SetSpecifier<T> {
    fn contains(&self, needle: &T) -> bool {
        match self {
            Self::None => false,
            Self::One(e) => e == needle,
            Self::Some(es) => es.contains(needle),
            Self::AllExcept(es) => !es.contains(needle),
            Self::All => true,
        }
    }

    /// Remove a single element from the set
    /// The element to remove **must** be in the set, otherwise may panic
    #[expect(clippy::unwrap_used, clippy::panic)]
    pub(crate) fn remove(&mut self, to_rm: &T) {
        debug_assert!(self.contains(to_rm));
        match self {
            Self::None => panic!(),
            Self::One(_) => {
                *self = Self::None;
            }
            Self::Some(es) => {
                let idx = es.iter().position(|e| e == to_rm).unwrap();
                es.remove(idx);
            }
            Self::AllExcept(excs) => {
                debug_assert!(!excs.contains(to_rm));
                excs.push(to_rm.to_owned());
            }
            Self::All => {
                *self = Self::AllExcept(vec![to_rm.to_owned()]);
            }
        }
    }
}

/// A program action that can be directly denied by a systemd option.
#[derive(Debug, Clone)]
pub(crate) enum DeniableAction {
    AcceptKeyboardSignal,
    AccessNetworkNamespaceEntry,
    AdviseOnOtherProcessMemory,
    CompatSyscall,
    ControlClock,
    ControlVirtualConsole,
    ExecGrantingPrivileges,
    HostMountNamespace,
    HugePageMemoryMapping,
    InspectTracedProcess,
    InspectUntracedProcess,
    JoinUserNamespace,
    KillOther,
    LockMemoryMapping,
    MakeMemoryExecutable,
    MknodSpecial,
    NetworkActivity(Box<NetworkDenial>),
    /// Any action on a matching path, or a failing removal from a matching directory
    PathAnyAccess(PathDescription),
    Read(PathBuf),
    RequestCapability(capctl::Cap),
    SetAlarm,
    /// Set a scheduling policy
    SetScheduler {
        allowed_without_reset_on_fork: Vec<SchedulingPolicy>,
    },
    Wakeup,
    /// Write to a matching path, its attributes excluded
    Write(PathDescription),
    WriteExecuteMemoryMapping,
}

impl DeniableAction {
    /// Returns true if this denied action would block the given program action
    #[expect(clippy::cognitive_complexity)] // one flat arm per variant
    pub(crate) fn denies(&self, action: &ProgramAction) -> bool {
        match self {
            Self::NetworkActivity(denied) => {
                matches!(action, ProgramAction::NetworkActivity(observed) if denied.denies(observed))
            }
            Self::AcceptKeyboardSignal => matches!(action, ProgramAction::AcceptKeyboardSignal),
            Self::AccessNetworkNamespaceEntry => {
                matches!(action, ProgramAction::AccessNetworkNamespaceEntry)
            }
            Self::AdviseOnOtherProcessMemory => {
                matches!(action, ProgramAction::AdviseOnOtherProcessMemory)
            }
            Self::CompatSyscall => matches!(action, ProgramAction::CompatSyscall),
            Self::ControlClock => matches!(action, ProgramAction::ControlClock),
            Self::ControlVirtualConsole => matches!(action, ProgramAction::ControlVirtualConsole),
            Self::ExecGrantingPrivileges => {
                matches!(action, ProgramAction::ExecGrantingPrivileges(_))
            }
            Self::HostMountNamespace => matches!(action, ProgramAction::HostMountNamespace),
            Self::HugePageMemoryMapping => {
                matches!(action, ProgramAction::HugePageMemoryMapping)
            }
            Self::InspectTracedProcess => matches!(action, ProgramAction::InspectTracedProcess),
            Self::InspectUntracedProcess => matches!(action, ProgramAction::InspectUntracedProcess),
            Self::JoinUserNamespace => matches!(action, ProgramAction::JoinUserNamespace),
            Self::KillOther => matches!(action, ProgramAction::KillOther),
            Self::LockMemoryMapping => matches!(action, ProgramAction::LockMemoryMapping),
            Self::MakeMemoryExecutable => matches!(action, ProgramAction::MakeMemoryExecutable),
            Self::MknodSpecial => matches!(action, ProgramAction::MknodSpecial),
            Self::PathAnyAccess(paths) => action.accessed_path().is_some_and(|p| paths.matches(p)),
            Self::Read(path) => matches!(action, ProgramAction::Read(p) if p == path),
            Self::RequestCapability(cap) => {
                matches!(action, ProgramAction::RequestCapability(c) if c == cap)
            }
            Self::SetAlarm => matches!(action, ProgramAction::SetAlarm),
            Self::SetScheduler {
                allowed_without_reset_on_fork: allowed,
            } => matches!(
                action,
                ProgramAction::SetScheduler { policy, reset_on_fork }
                    if *reset_on_fork || !allowed.contains(policy)
            ),
            Self::Wakeup => matches!(action, ProgramAction::Wakeup),
            Self::Write(paths) => matches!(
                action,
                ProgramAction::Write(p) | ProgramAction::WriteSpecial(p) if paths.matches(p)
            ),
            Self::WriteExecuteMemoryMapping => {
                matches!(action, ProgramAction::WriteExecuteMemoryMapping)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum OptionValueEffect {
    /// Deny an action
    DenyAction(DeniableAction),
    /// Fail syscalls with `REFUSED_SYSCALL_ERRNO`
    DenySyscalls(DenySyscalls),
    /// An initially empty mount at the base path
    EmptyMount(EmptyPathDescription),
    /// Mount hiding paths
    HiddenMount(MountedSubtree),
    /// Union of multiple effects
    Multiple(Vec<OptionValueEffect>),
    /// Mount paths as noexec
    NoExecMount(MountedSubtree),
    /// Mount paths as read only
    ReadOnlyMount(MountedSubtree),
}

impl OptionValueEffect {
    /// List the mount points a single (non-`Multiple`) effect sets up
    fn mount_points(&self) -> Vec<&PathBuf> {
        match self {
            OptionValueEffect::ReadOnlyMount(paths)
            | OptionValueEffect::NoExecMount(paths)
            | OptionValueEffect::HiddenMount(paths) => {
                iter::once(&paths.base).chain(&paths.exceptions).collect()
            }
            OptionValueEffect::EmptyMount(paths) => {
                iter::once(&paths.base).chain(paths.exceptions()).collect()
            }
            OptionValueEffect::DenyAction(_) | OptionValueEffect::DenySyscalls(_) => vec![],
            OptionValueEffect::Multiple(_) => unreachable!(),
        }
    }

    /// Check if a single (non-`Multiple`) effect applies to every command of the service, whatever its option
    pub(crate) fn reaches_every_command(&self) -> bool {
        matches!(
            self,
            OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace)
        )
    }

    /// Check if a single (non-`Multiple`) effect still mounts its exceptions after an action of any command
    pub(crate) fn keeps_exceptions_mounted(
        &self,
        action: &ProgramAction,
        prev_actions: &[ProgramAction],
    ) -> bool {
        let mut exceptions = match self {
            OptionValueEffect::ReadOnlyMount(paths) | OptionValueEffect::NoExecMount(paths) => {
                Either::Left(paths.exceptions.iter())
            }
            OptionValueEffect::EmptyMount(paths) => Either::Right(paths.exceptions()),
            _ => return true,
        };
        // A command lacking the exception mounts can remove or move their entries, which unmounts them in every
        // namespace or carries them along
        match action {
            ProgramAction::Create(path) => {
                !creates_entry_holding_exception(exceptions, path, prev_actions)
            }
            ProgramAction::RequireSameMount(a, b) => {
                exceptions.all(|e| a.starts_with(e) == b.starts_with(e))
            }
            ProgramAction::RequireNoMountWithin(path) => !exceptions.any(|e| e.starts_with(path)),
            _ => true,
        }
    }

    /// Check if a single (non-`Multiple`) effect is compatible with an action
    pub(crate) fn is_compatible_with(
        &self,
        action: &ProgramAction,
        prev_actions: &[ProgramAction],
    ) -> bool {
        match action {
            ProgramAction::RequireSameMount(a, b) => {
                return self
                    .mount_points()
                    .iter()
                    .all(|m| a.starts_with(m) == b.starts_with(m));
            }
            ProgramAction::RequireNoMountWithin(path) => {
                return !self.mount_points().iter().any(|m| m.starts_with(path));
            }
            ProgramAction::Create(_) if !self.keeps_exceptions_mounted(action, prev_actions) => {
                return false;
            }
            _ => (),
        }
        match self {
            OptionValueEffect::DenyAction(denied) => !denied.denies(action),
            OptionValueEffect::ReadOnlyMount(ro_paths) => match action {
                // A special file stays writable on a read-only mount
                ProgramAction::Write(path_action)
                | ProgramAction::SetAttributes(path_action)
                | ProgramAction::PivotRoot(path_action)
                | ProgramAction::Create(path_action) => !ro_paths.matches(path_action),
                // Removal also writes to the parent directory
                ProgramAction::Remove(path_action) => {
                    !ro_paths.matches(path_action)
                        && path_action
                            .parent()
                            .is_none_or(|pap| !ro_paths.matches(pap))
                }
                // The read-only mount fails the removal before it looks the entry up
                ProgramAction::RemoveAbsentFrom(dir) => !ro_paths.matches(dir),
                _ => true,
            },
            OptionValueEffect::NoExecMount(noexec_paths) => match action {
                ProgramAction::Exec(path_action) | ProgramAction::PivotRoot(path_action) => {
                    !noexec_paths.matches(path_action)
                }
                _ => true,
            },
            OptionValueEffect::EmptyMount(empty_paths) => {
                let was_created = |path: &Path| {
                    let creates =
                        |a: &ProgramAction| matches!(a, ProgramAction::Create(p) if p == path);
                    if empty_paths.shared {
                        prev_actions.iter().any(creates)
                    } else {
                        let (earlier_commands, last_command) = split_last_command(prev_actions);
                        // A creation of an entry an earlier command created may be an open expecting its content,
                        // which this mount lacks
                        last_command.iter().any(creates) && !earlier_commands.iter().any(creates)
                    }
                };
                // A path created on the empty base, outside the exceptions mounting existing host entries
                let created = |path: &Path| empty_paths.covers_for_read(path) && was_created(path);
                let writable_entry =
                    |path: &Path| !empty_paths.covers_for_write(path) || created(path);
                let writable = |path: &Path| {
                    writable_entry(path)
                        // The writable base itself exists, empty
                        || (!empty_paths.base_ro && path == empty_paths.base)
                };
                match action {
                    // A special file stays writable on a read-only mount, so it only needs to exist
                    ProgramAction::Read(path_action)
                    | ProgramAction::WriteSpecial(path_action)
                    | ProgramAction::Exec(path_action) => {
                        !empty_paths.covers_for_read(path_action) || was_created(path_action)
                    }
                    ProgramAction::Write(path_action)
                    | ProgramAction::SetAttributes(path_action) => writable(path_action),
                    // The removal needs a writable directory to fail on the absent entry
                    ProgramAction::RemoveAbsentFrom(dir) => writable(dir),
                    // The writable base lacks the content of the new root
                    ProgramAction::PivotRoot(path_action) => writable_entry(path_action),
                    ProgramAction::Remove(path_action) => {
                        (!empty_paths.covers_for_write(path_action)
                            && path_action
                                .parent()
                                .is_none_or(|pap| !empty_paths.covers_for_write(pap)))
                            || created(path_action)
                    }
                    // Processes outside the service look the socket up in the host's mounts
                    ProgramAction::BindUnixSocket(path_action) => path_action
                        .parent()
                        .is_none_or(|pap| !empty_paths.covers_for_write(pap)),
                    ProgramAction::Create(path_action) => {
                        !empty_paths.covers_for_write(path_action)
                            || (!empty_paths.base_ro
                                && path_action
                                    .parent()
                                    .is_some_and(|pap| pap == empty_paths.base || created(pap)))
                    }
                    _ => true,
                }
            }
            OptionValueEffect::HiddenMount(removed_paths) => action
                .accessed_path()
                .is_none_or(|p| !removed_paths.matches(p)),
            OptionValueEffect::DenySyscalls(denied) => match action {
                ProgramAction::Syscalls(syscalls) => {
                    let denied_syscalls = denied.syscalls();
                    !syscalls
                        .iter()
                        .any(|name| denied_syscalls.contains(name.as_str()))
                }
                _ => true,
            },
            OptionValueEffect::Multiple(_) => {
                unreachable!()
            }
        }
    }

    /// Check if a single (non-`Multiple`) effect lets a command start in a working directory, given all actions
    pub(crate) fn allows_working_dir(&self, working_dir: &Path, actions: &[ProgramAction]) -> bool {
        match self {
            // systemd refuses a working directory on a kernel API file system when the service has a mount namespace
            OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace) => {
                !API_VFS_PATHS.iter().any(|p| working_dir.starts_with(p))
            }
            OptionValueEffect::HiddenMount(hidden_paths) => !hidden_paths.matches(working_dir),
            // The base exists, and an exception mounts the host entry an access shows exists
            OptionValueEffect::EmptyMount(empty_paths) => {
                *working_dir == empty_paths.base
                    || !empty_paths.covers_for_read(working_dir)
                    || empty_paths.exceptions().any(|e| {
                        e.starts_with(working_dir)
                            && actions.iter().any(|a| shows_entry_within(a, e))
                    })
            }
            _ => true,
        }
    }

    /// Check if a single (non-`Multiple`) effect keeps a host path visible to the service manager
    pub(crate) fn keeps_required_path(&self, path: &Path) -> bool {
        match self {
            // The service manager mounts an exception below the path after the entry requiring it
            OptionValueEffect::EmptyMount(empty_paths) => {
                empty_paths.base == path || !empty_paths.covers_for_read(path)
            }
            _ => true,
        }
    }

    /// Get an iterator over effects
    pub(crate) fn iter(&self) -> slice::Iter<'_, Self> {
        match self {
            OptionValueEffect::Multiple(effs) => effs.iter(),
            _ => slice::from_ref(self).iter(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum DenySyscalls {
    /// See <https://github.com/systemd/systemd/blob/v254/src/shared/seccomp-util.c#L306>
    /// for the content of each class
    Class(&'static str),
    Single(&'static str),
}

impl DenySyscalls {
    /// Get denied syscall names
    pub(crate) fn syscalls(&self) -> HashSet<&'static str> {
        match self {
            Self::Class(class) => {
                #[expect(clippy::unwrap_used)]
                let mut content: HashSet<_> = SYSCALL_CLASSES
                    .get(class)
                    .unwrap()
                    .iter()
                    .copied()
                    .collect();
                while content.iter().any(|e| e.starts_with('@')) {
                    content = content
                        .iter()
                        .filter_map(|c| {
                            #[expect(clippy::unwrap_used)]
                            c.strip_prefix('@')
                                .map(|cn| SYSCALL_CLASSES.get(cn).unwrap())
                        })
                        .flatten()
                        .chain(content.iter().filter(|e| !e.starts_with('@')))
                        .copied()
                        .collect();
                }
                content
            }
            Self::Single(sc) => HashSet::from([sc.to_owned()]),
        }
    }
}

/// A systemd option with a value, as would be present in a config file
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub(crate) struct OptionWithValue {
    pub name: &'static str,
    pub value: OptionValue,
}

impl OptionWithValue {
    /// Merge current option with another if we can, return true if we succeeded
    pub(crate) fn merge(&mut self, other: &Self) -> bool {
        self.name == other.name
            && match (&mut self.value, &other.value) {
                (OptionValue::List(list), OptionValue::List(olist)) => {
                    let ListOptionValue {
                        values,
                        value_if_empty,
                        option_prefix,
                        elem_prefix,
                        elem_suffix,
                        repeat_option,
                        mode,
                        paths,
                    } = &mut **list;
                    let ListOptionValue {
                        values: ovalues,
                        value_if_empty: ovalue_if_empty,
                        option_prefix: ooption_prefix,
                        elem_prefix: oelem_prefix,
                        elem_suffix: oelem_suffix,
                        repeat_option: orepeat_option,
                        mode: omode,
                        paths: opaths,
                    } = &**olist;
                    let mergeable = value_if_empty == ovalue_if_empty
                        && option_prefix == ooption_prefix
                        && elem_prefix == oelem_prefix
                        && elem_suffix == oelem_suffix
                        && repeat_option == orepeat_option
                        && mode == omode
                        && paths == opaths;
                    if mergeable {
                        values.extend(ovalues.iter().cloned());
                        values.sort_unstable();
                    }
                    mergeable
                }
                _ => false,
            }
    }
}

impl fmt::Display for OptionWithValue {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self.value {
            OptionValue::Boolean(value) => {
                write!(f, "{}={}", self.name, if *value { "true" } else { "false" })
            }
            OptionValue::String(value) => write!(f, "{}={}", self.name, value),
            OptionValue::List(list) => {
                let ListOptionValue {
                    values,
                    value_if_empty,
                    option_prefix,
                    elem_prefix,
                    elem_suffix,
                    repeat_option,
                    paths,
                    ..
                } = &**list;
                if values.is_empty() {
                    write!(f, "{}=", self.name)?;
                    if let Some(value_if_empty) = value_if_empty {
                        write!(f, "{value_if_empty}")
                    } else {
                        unreachable!()
                    }
                } else {
                    let prefix = format!("{name}={option_prefix}", name = self.name);
                    let separator = if *repeat_option {
                        format!("\n{prefix}")
                    } else {
                        " ".to_owned()
                    };
                    let rendered = values
                        .iter()
                        .map(|v| {
                            if paths.is_some() {
                                path_entry(elem_prefix, v, elem_suffix)
                            } else {
                                format!("{elem_prefix}{v}{elem_suffix}")
                            }
                        })
                        .join(&separator);
                    write!(f, "{prefix}{rendered}")
                }
            }
        }
    }
}

/// Privileges of the process generating options
pub(crate) struct ProcessPrivileges {
    /// Effective user ID is 0
    pub root: bool,
    pub no_new_privs: bool,
}

impl ProcessPrivileges {
    /// Privileges of a root process
    pub(crate) const ROOT: Self = Self {
        root: true,
        no_new_privs: false,
    };
}

/// Context passed to option builders to determine which options are enabled
pub(crate) struct OptionContext<'a> {
    pub systemd_version: &'a SystemdVersion,
    pub kernel_version: &'a KernelVersion,
    pub sysctl_state: &'a sysctl::State,
    pub instance_kind: &'a systemd::InstanceKind,
    pub privileges: &'a ProcessPrivileges,
    /// Root directory the paths options mount are resolved in
    pub root: &'a Path,
    pub hardening_opts: &'a HardeningOptions,
    /// Whether the service has commands run without sandboxing
    pub unsandboxed_commands: bool,
}

impl OptionContext<'_> {
    fn is_system_instance(&self) -> bool {
        matches!(self.instance_kind, systemd::InstanceKind::System)
    }

    fn can_use_namespaces(&self) -> bool {
        self.is_system_instance()
            || (self.sysctl_state.kernel_unprivileged_userns_clone
                && self.sysctl_state.user_max_user_namespaces > 0
                && !self
                    .sysctl_state
                    .kernel_apparmor_restrict_unprivileged_userns)
    }

    fn systemd_min_version(&self, major: u16, minor: u16) -> bool {
        *self.systemd_version >= SystemdVersion::new(major, minor)
    }

    fn kernel_min_version(&self, major: u16, minor: u16, patch: u16) -> bool {
        *self.kernel_version >= KernelVersion::new(major, minor, patch)
    }

    /// Resolve the symlinks of an absolute path an option mounts
    fn mount_path(&self, path: &str) -> PathBuf {
        #[expect(clippy::unwrap_used)] // the walk ends with the resolved path
        self.mount_path_walk(path).pop().unwrap()
    }

    /// List the paths walked to resolve an absolute path an option mounts, ending with the resolved path
    #[expect(clippy::unwrap_used)] // the walk stays below its root
    fn mount_path_walk(&self, path: &str) -> Vec<PathBuf> {
        let mut resolved = self.root.join(path.trim_start_matches('/'));
        let walk = PathWalk {
            start: self.root,
            root: self.root,
            same_mount: false,
        };
        let mut actions = Vec::new();
        traverse_path_within(&mut resolved, &walk, None, true, &mut actions);
        actions
            .iter()
            .filter_map(ProgramAction::accessed_path)
            .chain(iter::once(resolved.as_path()))
            .map(|p| Path::new("/").join(p.strip_prefix(self.root).unwrap()))
            .collect()
    }
}

/// Iterate over the paths `ProtectSystem=` and `ProtectHome=` can put a read-only entry on
// systemd, 262 included, loses an exec attribute set on one of them when a parent is read-only too:
// https://github.com/systemd/systemd/issues/45134
fn protect_read_only_paths() -> impl Iterator<Item = &'static str> {
    PROTECT_SYSTEM_PATHS
        .into_iter()
        .chain([PROTECT_SYSTEM_FULL_PATH])
        .chain(PROTECT_HOME_PATHS)
}

/// Check whether an action shows a host entry exists at or below a path
fn shows_entry_within(action: &ProgramAction, path: &Path) -> bool {
    !matches!(action, ProgramAction::RemoveAbsentFrom(_))
        && action.accessed_path().is_some_and(|p| p.starts_with(path))
}

/// Check whether a created path holds an exception at or below it, with no earlier action of the creating command
/// showing an entry at or below it
fn creates_entry_holding_exception<'a>(
    mut exceptions: impl Iterator<Item = &'a PathBuf>,
    created: &Path,
    prev_actions: &[ProgramAction],
) -> bool {
    // An exception mounts nothing when its host entry is missing, and an earlier access shows the entry exists
    exceptions.any(|e| e.starts_with(created))
        && !prev_actions
            .iter()
            .rev()
            .take_while(|a| !matches!(a, ProgramAction::CommandStart))
            .any(|a| shows_entry_within(a, created))
}

/// Find the deepest common ancestor of two paths
fn common_ancestor(a: &Path, b: &Path) -> Option<PathBuf> {
    a.ancestors()
        .find(|p| b.starts_with(p))
        .map(Path::to_path_buf)
}

/// Get a path as option value text, or `None` if it holds characters unsupported there
fn option_value_text(path: &Path) -> Option<&str> {
    path.to_str()
        .filter(|s| !s.contains(|c: char| c.is_control() || c == '\'' || c == '"'))
}

/// Format an entry of a path list in unit file syntax
fn path_entry(prefix: &str, path: &str, suffix: &str) -> String {
    let path = path.replace('%', "%%");
    if path.contains([' ', ':', '\\']) {
        let path = path.replace('\\', r"\\").replace(':', r"\:");
        format!("\"{prefix}{path}{suffix}\"")
    } else {
        format!("{prefix}{path}{suffix}")
    }
}

/// Check whether an option value holds only paths ignored if missing
fn is_optional_path_list(value: &str) -> bool {
    parse_path_list(value, IGNORE_MISSING_PREFIX, "").is_some()
}

/// Parse absolute paths formatted by `path_entry`, or return `None` if formatting them gives another text
fn parse_path_list(value: &str, prefix: &str, suffix: &str) -> Option<Vec<String>> {
    let paths: Vec<_> = raw_words(value)
        .ok()?
        .iter()
        .map(|word| {
            let entry = word
                .strip_prefix('"')
                .and_then(|word| word.strip_suffix('"'))
                .unwrap_or(word)
                .replace(r"\:", ":")
                .replace(r"\\", r"\")
                .replace("%%", "%");
            let path = Path::new(entry.strip_prefix(prefix)?.strip_suffix(suffix)?);
            option_value_text(path)
                .filter(|_| path.is_absolute())
                .map(ToOwned::to_owned)
        })
        .collect::<Option<_>>()?;
    let formatted = paths
        .iter()
        .map(|path| path_entry(prefix, path, suffix))
        .join(" ");
    (!paths.is_empty() && formatted == value).then_some(paths)
}

fn action_path_exception(action_path: PathBuf) -> PathBuf {
    if action_path
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        // systemd follows symlinks, so won't bind mount the symlink,
        // add exception for parent instead
        action_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or(action_path)
    } else {
        action_path
    }
}

/// Add action denials to an effect
fn deny_actions(effect: OptionValueEffect, denied: &[DeniableAction]) -> OptionValueEffect {
    let mut effects = match effect {
        OptionValueEffect::Multiple(effects) => effects,
        effect => vec![effect],
    };
    effects.extend(denied.iter().cloned().map(OptionValueEffect::DenyAction));
    OptionValueEffect::Multiple(effects)
}

pub(crate) fn build_options(ctx: &OptionContext<'_>) -> Vec<OptionDescription> {
    // Build options from the static registry
    OPTION_SPECS
        .iter()
        .filter(|spec| spec.enabled_if(ctx))
        .map(|spec| {
            let mut desc = spec.build(ctx);
            let mut denied = Vec::new();
            if !ctx.is_system_instance() {
                // A user manager applies options under `no_new_privs` or in a user namespace, both voiding the
                // privileges an exec grants
                if !ctx.privileges.no_new_privs {
                    denied.push(DeniableAction::ExecGrantingPrivileges);
                    // Under `no_new_privs`, no exec grants a helper the privileges to map IDs other than the caller's
                    // into a new user namespace; as an approximation, a program joining a user namespace is assumed
                    // to create one with such a helper when it finds none to join
                    if !spec.implies_user_namespace() {
                        denied.push(DeniableAction::JoinUserNamespace);
                    }
                }
                // From the user namespace a user manager sets up for these options, the kernel refuses ptrace access
                // checks on processes outside it, which guard many of their procfs entries, and joins of their user
                // namespace
                if spec.implies_user_namespace() {
                    denied.extend([
                        DeniableAction::JoinUserNamespace,
                        DeniableAction::InspectUntracedProcess,
                    ]);
                    // Before v254, a user manager sets up this user namespace only on request:
                    // https://github.com/systemd/systemd/blob/v254/NEWS#L37
                    if !ctx.systemd_min_version(254, 0) {
                        desc.required_option = Some(OptionWithValue {
                            name: "PrivateUsers",
                            value: OptionValue::Boolean(true),
                        });
                    }
                }
            }
            if !denied.is_empty() {
                desc.possible_values = desc
                    .possible_values
                    .into_iter()
                    .map(|value| OptionValueDescription {
                        desc: match value.desc {
                            OptionEffect::Simple {
                                effect,
                                required_paths,
                            } => OptionEffect::Simple {
                                effect: deny_actions(effect, &denied),
                                required_paths,
                            },
                            OptionEffect::Cumulative(effects) => OptionEffect::Cumulative(
                                effects
                                    .into_iter()
                                    .map(|effect| deny_actions(effect, &denied))
                                    .collect(),
                            ),
                        },
                        ..value
                    })
                    .collect();
            }
            desc
        })
        .filter(|desc| {
            ctx.hardening_opts
                .systemd_options
                .as_ref()
                .is_none_or(|whitelist| whitelist.iter().any(|wo| desc.name == wo))
        })
        .collect()
}

/// Find the first line that no described option can generate
pub(crate) fn first_unrecognized_option_line<'a>(
    text: &'a str,
    options: &[OptionDescription],
) -> Option<&'a str> {
    // Unlike `lines`, this keeps a carriage return, which ends a line for systemd
    text.split('\n')
        .find(|line| !text.is_empty() && !is_generated_option(line, options))
}

/// Check whether a described option can generate a line
fn is_generated_option(line: &str, options: &[OptionDescription]) -> bool {
    line.split_once('=').is_some_and(|(name, value)| {
        options.iter().any(|option| {
            (option.name == name
                && option.possible_values.iter().any(|desc| match &desc.value {
                    OptionValue::List(list) => list.can_generate(value),
                    OptionValue::Boolean(expected) => value.parse() == Ok(*expected),
                    OptionValue::String(expected) => value == expected,
                }))
                || option.updater.is_some_and(|updater| {
                    updater
                        .dynamic_options()
                        .iter()
                        .any(|(dynamic_name, can_generate)| {
                            *dynamic_name == name && can_generate(value)
                        })
                })
                || option
                    .required_option
                    .as_ref()
                    .is_some_and(|required| required.to_string() == line)
        })
    })
}
