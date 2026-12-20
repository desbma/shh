//! Tracked sockets and the process file descriptors designating them

use std::{collections::HashMap, os::fd::RawFd};

use nix::libc::pid_t;

use crate::{
    strace::FdMetadata,
    summarize::{SocketFamily, SocketType, by_pid::SharedByPid},
};

/// Address family info for a socket
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(Eq, PartialEq))]
pub(crate) enum SocketAfInfo {
    Ipv4,
    Ipv6 { v6only: Option<bool> },
    Other(String),
}

impl SocketAfInfo {
    pub(crate) fn is_dual_stack(&self, bindv6only_default: bool) -> bool {
        matches!(self, Self::Ipv6 { v6only } if !v6only.unwrap_or(bindv6only_default))
    }

    pub(crate) fn family(&self) -> SocketFamily {
        match self {
            Self::Ipv4 => SocketFamily::Ipv4,
            Self::Ipv6 { .. } => SocketFamily::Ipv6,
            Self::Other(s) => SocketFamily::Other(s.clone()),
        }
    }
}

impl From<SocketFamily> for SocketAfInfo {
    fn from(af: SocketFamily) -> Self {
        match af {
            SocketFamily::Ipv4 => Self::Ipv4,
            SocketFamily::Ipv6 => Self::Ipv6 { v6only: None },
            SocketFamily::Other(s) => Self::Other(s),
        }
    }
}

/// Tracked socket information
#[derive(Debug)]
#[cfg_attr(test, derive(Eq, PartialEq))]
pub(crate) struct SocketInfo {
    pub socket_type: SocketType,
    pub af: SocketAfInfo,
    pub connected: bool,
    /// Label of the socket's descriptor metadata
    pub label: Option<String>,
}

impl SocketInfo {
    /// Tell whether a descriptor with the given metadata may designate the socket
    pub(crate) fn matches_metadata(&self, metadata: Option<&FdMetadata>) -> bool {
        match metadata {
            Some(FdMetadata::Socket { label, .. }) => self.label.as_ref() == Some(label),
            Some(_) => false,
            None => self.label.is_none(),
        }
    }
}

/// Index of a tracked socket
type SocketId = usize;

/// Reference from a descriptor to a tracked socket
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(Eq, PartialEq))]
enum SocketRef {
    Id(SocketId),
    /// The socket registered under descriptor metadata, if any
    Metadata(FdMetadata),
}

/// Process fd-table topology and shared socket state
///
/// Descriptor closures are not tracked
#[derive(Debug, Default)]
#[cfg_attr(test, derive(Eq, PartialEq))]
pub(crate) struct ProcessFdTracker {
    /// Tracked socket references of each process's fd table, keyed by descriptor
    tables: SharedByPid<HashMap<RawFd, SocketRef>>,
    /// Tracked sockets, shared by the descriptors designating them
    sockets: Vec<SocketInfo>,
    /// Tracked socket IDs keyed by the metadata of their descriptors
    metadata_ids: HashMap<FdMetadata, SocketId>,
}

impl ProcessFdTracker {
    /// Register socket info for a PID and socket file descriptor
    pub(crate) fn add_sock_info(&mut self, pid: pid_t, fd: RawFd, info: SocketInfo) {
        self.tables
            .get_mut(pid)
            .insert(fd, SocketRef::Id(self.sockets.len()));
        self.sockets.push(info);
    }

    /// Get socket info for a PID and socket file descriptor
    pub(crate) fn get_sock_info(&self, pid: pid_t, fd: RawFd) -> Option<&SocketInfo> {
        self.sockets.get(self.socket_id(pid, fd)?)
    }

    /// Get mutable socket info for a PID and socket file descriptor
    pub(crate) fn get_sock_info_mut(&mut self, pid: pid_t, fd: RawFd) -> Option<&mut SocketInfo> {
        let socket_id = self.socket_id(pid, fd)?;
        self.sockets.get_mut(socket_id)
    }

    /// Register descriptor metadata for the tracked socket a descriptor designates
    pub(crate) fn register_metadata(&mut self, pid: pid_t, fd: RawFd, metadata: &FdMetadata) {
        if let Some(socket_id) = self.socket_id(pid, fd) {
            self.metadata_ids.insert(metadata.clone(), socket_id);
        }
    }

    /// Make a descriptor designate the tracked socket registered under its metadata, now or later, or none without
    /// metadata
    pub(crate) fn designate_by_metadata(
        &mut self,
        pid: pid_t,
        fd: RawFd,
        metadata: Option<&FdMetadata>,
    ) {
        let mut table = self.tables.get_mut(pid);
        if let Some(metadata) = metadata {
            table.insert(fd, SocketRef::Metadata(metadata.clone()));
        } else {
            table.remove(&fd);
        }
    }

    /// Make a descriptor designate the same tracked socket as a descriptor of a process, or none
    pub(crate) fn dup_fd(&mut self, old: Option<(pid_t, RawFd)>, pid: pid_t, new_fd: RawFd) {
        let socket_ref =
            old.and_then(|(old_pid, old_fd)| self.tables.get(old_pid).get(&old_fd).cloned());
        let mut table = self.tables.get_mut(pid);
        if let Some(socket_ref) = socket_ref {
            table.insert(new_fd, socket_ref);
        } else {
            table.remove(&new_fd);
        }
    }

    /// Register a child process, and wether or it shares its parent fds
    pub(crate) fn add_child_proc(
        &mut self,
        parent_pid: pid_t,
        child_pid: pid_t,
        share_fd_table: bool,
    ) {
        self.tables
            .add_child_proc(parent_pid, child_pid, share_fd_table);
    }

    /// Ensure a process has its own private fd table
    pub(crate) fn split_fd_table(&mut self, pid: pid_t) {
        self.tables.split(pid);
    }

    /// Forget the fd table of an exited process
    pub(crate) fn remove_proc(&mut self, pid: pid_t) {
        self.tables.remove(pid);
    }

    /// Give a process leader its own copy of the fd table of the thread taking its place
    pub(crate) fn supersede_proc(&mut self, leader_pid: pid_t, exec_tid: pid_t) {
        self.tables.supersede(leader_pid, exec_tid);
        self.tables.split(leader_pid);
    }

    /// Get the ID of the tracked socket a descriptor designates
    fn socket_id(&self, pid: pid_t, fd: RawFd) -> Option<SocketId> {
        match self.tables.get(pid).get(&fd)? {
            SocketRef::Id(socket_id) => Some(*socket_id),
            SocketRef::Metadata(metadata) => self.metadata_ids.get(metadata).copied(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        strace::{Expression, ProcessEvent, Syscall, TraceItem},
        summarize::{
            ActivityAddress, NetworkActivity, NetworkActivityKind, ProgramAction,
            handlers::tests::{
                binary_or_flags, bind_inet_action, buf_expr, call_item, dispatch, item_actions,
                make_bind_inet, make_failed_syscall, make_socket_inet, make_syscall, named_symbol,
            },
            program_state, summarize,
        },
    };

    // Helper to create a clone/clone3 syscall
    fn make_clone(parent_pid: pid_t, child_pid: pid_t, clone_files: bool) -> Syscall {
        let flags = if clone_files {
            binary_or_flags(&["CLONE_FILES", "SIGCHLD"])
        } else {
            named_symbol("SIGCHLD")
        };
        let mut sc = make_syscall(
            "clone3",
            vec![Expression::Struct(HashMap::from([(
                "flags".to_owned(),
                flags,
            )]))],
            i64::from(child_pid),
        );
        sc.pid = parent_pid;
        sc
    }

    // Helper to create a fork/vfork syscall
    fn make_fork(parent_pid: pid_t, child_pid: pid_t) -> Syscall {
        let mut sc = make_syscall("vfork", vec![], i64::from(child_pid));
        sc.pid = parent_pid;
        sc
    }

    // Helper to create an unshare(CLONE_FILES) syscall
    fn make_unshare_files(pid: pid_t) -> Syscall {
        let mut sc = make_syscall("unshare", vec![named_symbol("CLONE_FILES")], 0);
        sc.pid = pid;
        sc
    }

    // A child sees its parent's sockets, whatever syscall created it
    #[test]
    fn child_inherits_parent_sockets() {
        for name in ["clone", "clone3", "fork", "vfork"] {
            let mut child = if name.starts_with("clone") {
                make_clone(1000, 2000, true)
            } else {
                make_fork(1000, 2000)
            };
            child.name = name.into();
            // Parent opens a stream socket on fd 3, then child binds fd 3 => should resolve to stream
            let syscalls = [
                make_socket_inet(1000, "SOCK_STREAM", 3),
                child,
                make_bind_inet(2000, 3, 80),
            ]
            .map(|sc| Ok(TraceItem::Complete(Box::new(sc))));
            assert_eq!(
                summarize(syscalls, program_state()).unwrap(),
                vec![
                    ProgramAction::NetworkActivity(
                        NetworkActivity {
                            af: SocketFamily::Ipv4,
                            socket_type: SocketType::Stream,
                            kind: NetworkActivityKind::SocketCreation,
                            local_port: None,
                            address: ActivityAddress::None
                        }
                        .into()
                    ),
                    bind_inet_action(SocketType::Stream, 80),
                    ProgramAction::Syscalls(
                        ["socket", name, "bind"]
                            .into_iter()
                            .map(Into::into)
                            .collect()
                    ),
                ]
            );
        }
    }

    #[test]
    fn bind_handler_socket_type_isolated_between_processes() {
        let socket_pid_1000 = make_socket_inet(1000, "SOCK_STREAM", 3);
        let socket_pid_3000 = make_socket_inet(3000, "SOCK_DGRAM", 3);
        let bind_sc = make_bind_inet(1000, 3, 80);

        let mut actions = vec![];
        let mut state = program_state();

        dispatch(&socket_pid_1000, &mut actions, &mut state);
        dispatch(&socket_pid_3000, &mut actions, &mut state);
        dispatch(&bind_sc, &mut actions, &mut state);

        assert_eq!(
            actions.last(),
            Some(&bind_inet_action(SocketType::Stream, 80))
        );
    }

    // fork creates independent copy: new socket in child doesn't affect parent
    #[test]
    fn fork_independent_tables() {
        let mut actions = vec![];
        let mut state = program_state();

        // Parent opens a stream socket on fd 3
        dispatch(
            &make_socket_inet(1000, "SOCK_STREAM", 3),
            &mut actions,
            &mut state,
        );

        // fork => child 2000 gets a copy
        dispatch(&make_fork(1000, 2000), &mut actions, &mut state);

        // Child opens a datagram socket reusing fd 3 (after closing it)
        dispatch(
            &make_socket_inet(2000, "SOCK_DGRAM", 3),
            &mut actions,
            &mut state,
        );

        // Parent binds fd 3 => should still be stream (child's change didn't affect parent)
        dispatch(&make_bind_inet(1000, 3, 80), &mut actions, &mut state);

        let bind_action = actions.last().unwrap();
        assert_eq!(bind_action, &bind_inet_action(SocketType::Stream, 80));

        // Child binds fd 3 => should be datagram
        dispatch(&make_bind_inet(2000, 3, 8080), &mut actions, &mut state);

        let child_bind = actions.last().unwrap();
        assert_eq!(child_bind, &bind_inet_action(SocketType::Datagram, 8080));
    }

    // clone3 with CLONE_FILES shares the fd table: new socket visible to both
    #[test]
    fn clone_files_shares_fd_table() {
        let mut actions = vec![];
        let mut state = program_state();

        // Parent opens a stream socket on fd 3
        dispatch(
            &make_socket_inet(1000, "SOCK_STREAM", 3),
            &mut actions,
            &mut state,
        );

        // clone3 with CLONE_FILES => shared fd table
        dispatch(&make_clone(1000, 2000, true), &mut actions, &mut state);

        // Child opens a datagram socket on fd 5 => parent should also see it
        dispatch(
            &make_socket_inet(2000, "SOCK_DGRAM", 5),
            &mut actions,
            &mut state,
        );

        // Parent binds fd 5 => should resolve to datagram (shared table)
        dispatch(&make_bind_inet(1000, 5, 443), &mut actions, &mut state);

        let bind_action = actions.last().unwrap();
        assert_eq!(bind_action, &bind_inet_action(SocketType::Datagram, 443));
    }

    // clone3 without CLONE_FILES copies the fd table (like fork)
    #[test]
    fn clone_without_clone_files_copies_fd_table() {
        let mut actions = vec![];
        let mut state = program_state();

        // Parent opens a stream socket on fd 3
        dispatch(
            &make_socket_inet(1000, "SOCK_STREAM", 3),
            &mut actions,
            &mut state,
        );

        // clone3 without CLONE_FILES => independent copy
        dispatch(&make_clone(1000, 2000, false), &mut actions, &mut state);

        // Child opens a datagram socket on fd 3 (overwriting the copied stream entry)
        dispatch(
            &make_socket_inet(2000, "SOCK_DGRAM", 3),
            &mut actions,
            &mut state,
        );

        // Parent binds fd 3 => still stream (independent table)
        dispatch(&make_bind_inet(1000, 3, 80), &mut actions, &mut state);

        let bind_action = actions.last().unwrap();
        assert_eq!(bind_action, &bind_inet_action(SocketType::Stream, 80));
    }

    // unshare(CLONE_FILES) splits a previously shared fd table
    #[test]
    fn unshare_splits_shared_fd_table() {
        let mut actions = vec![];
        let mut state = program_state();

        // Parent opens a stream socket on fd 3
        dispatch(
            &make_socket_inet(1000, "SOCK_STREAM", 3),
            &mut actions,
            &mut state,
        );

        // clone3 with CLONE_FILES => shared fd table
        dispatch(&make_clone(1000, 2000, true), &mut actions, &mut state);

        // Child calls unshare(CLONE_FILES) => splits off its own table (copy of shared)
        dispatch(&make_unshare_files(2000), &mut actions, &mut state);

        // Child opens a datagram socket on fd 3 (in its now-private table)
        dispatch(
            &make_socket_inet(2000, "SOCK_DGRAM", 3),
            &mut actions,
            &mut state,
        );

        // Parent binds fd 3 => still stream (unshare isolated the child)
        dispatch(&make_bind_inet(1000, 3, 80), &mut actions, &mut state);

        let parent_bind = actions.last().unwrap();
        assert_eq!(parent_bind, &bind_inet_action(SocketType::Stream, 80));

        // Child binds fd 3 => datagram (its own table)
        dispatch(&make_bind_inet(2000, 3, 8080), &mut actions, &mut state);

        let child_bind = actions.last().unwrap();
        assert_eq!(child_bind, &bind_inet_action(SocketType::Datagram, 8080));
    }

    // unshare preserves existing socket types from the shared table
    #[test]
    fn unshare_preserves_existing_socket_types() {
        let mut actions = vec![];
        let mut state = program_state();

        // Parent opens a stream socket on fd 3
        dispatch(
            &make_socket_inet(1000, "SOCK_STREAM", 3),
            &mut actions,
            &mut state,
        );

        // clone3 with CLONE_FILES
        dispatch(&make_clone(1000, 2000, true), &mut actions, &mut state);

        // child unshares
        dispatch(&make_unshare_files(2000), &mut actions, &mut state);

        // Child should still see fd 3 as a stream socket (copied during unshare)
        assert_eq!(
            state.proc_fd.get_sock_info(2000, 3),
            Some(&SocketInfo {
                socket_type: SocketType::Stream,
                af: SocketAfInfo::Ipv4,
                connected: false,
                label: None,
            })
        );
    }

    // Multiple children sharing same fd table via CLONE_FILES all see each other's sockets
    #[test]
    fn multiple_children_share_fd_table() {
        let mut actions = vec![];
        let mut state = program_state();

        // Parent opens a stream socket on fd 3
        dispatch(
            &make_socket_inet(1000, "SOCK_STREAM", 3),
            &mut actions,
            &mut state,
        );

        // clone3 with CLONE_FILES => child 2000 shares fd table
        dispatch(&make_clone(1000, 2000, true), &mut actions, &mut state);

        // clone3 with CLONE_FILES => child 3000 also shares the same fd table
        dispatch(&make_clone(1000, 3000, true), &mut actions, &mut state);

        // Child 2000 opens a datagram socket on fd 5
        dispatch(
            &make_socket_inet(2000, "SOCK_DGRAM", 5),
            &mut actions,
            &mut state,
        );

        // Child 3000 binds fd 5 => should resolve to datagram (shared table)
        dispatch(&make_bind_inet(3000, 5, 53), &mut actions, &mut state);

        let bind_action = actions.last().unwrap();
        assert_eq!(bind_action, &bind_inet_action(SocketType::Datagram, 53));
    }

    // Bind with unknown fd (no prior socket call) produces no network action
    #[test]
    fn bind_unknown_fd_no_action() {
        let mut actions = vec![];
        let mut state = program_state();

        // Bind fd 3 without any prior socket() => no socket type known
        dispatch(&make_bind_inet(1000, 3, 80), &mut actions, &mut state);

        assert!(actions.is_empty());
    }

    // Grandchild inherits shared fd table through chain of clone(CLONE_FILES)
    #[test]
    fn grandchild_inherits_shared_table() {
        let mut actions = vec![];
        let mut state = program_state();

        // Parent opens a stream socket on fd 3
        dispatch(
            &make_socket_inet(1000, "SOCK_STREAM", 3),
            &mut actions,
            &mut state,
        );

        // clone with CLONE_FILES => child 2000
        dispatch(&make_clone(1000, 2000, true), &mut actions, &mut state);

        // child 2000 clone with CLONE_FILES => grandchild 3000
        dispatch(&make_clone(2000, 3000, true), &mut actions, &mut state);

        // Grandchild binds fd 3 => should see stream
        dispatch(&make_bind_inet(3000, 3, 80), &mut actions, &mut state);

        let bind_action = actions.last().unwrap();
        assert_eq!(bind_action, &bind_inet_action(SocketType::Stream, 80));
    }

    // fork then clone(CLONE_FILES): forked child has independent table,
    // cloned grandchild shares with its parent but not grandparent
    #[test]
    fn fork_then_clone_files_mixed_semantics() {
        let mut actions = vec![];
        let mut state = program_state();

        // Parent opens a stream socket on fd 3
        dispatch(
            &make_socket_inet(1000, "SOCK_STREAM", 3),
            &mut actions,
            &mut state,
        );

        // fork => child 2000 (independent copy)
        dispatch(&make_fork(1000, 2000), &mut actions, &mut state);

        // child 2000 opens a datagram socket on fd 4
        dispatch(
            &make_socket_inet(2000, "SOCK_DGRAM", 4),
            &mut actions,
            &mut state,
        );

        // child 2000 clones with CLONE_FILES => grandchild 3000 shares with 2000
        dispatch(&make_clone(2000, 3000, true), &mut actions, &mut state);

        // Grandchild binds fd 4 => should see datagram (shared with child 2000)
        dispatch(&make_bind_inet(3000, 4, 53), &mut actions, &mut state);

        let gc_bind = actions.last().unwrap();
        assert_eq!(gc_bind, &bind_inet_action(SocketType::Datagram, 53));

        // Parent should NOT see fd 4 (fork created independent table)
        assert!(state.proc_fd.get_sock_info(1000, 4).is_none());

        // Grandchild binds fd 3 => should see stream (copied from parent at fork time)
        dispatch(&make_bind_inet(3000, 3, 443), &mut actions, &mut state);

        let gc_bind2 = actions.last().unwrap();
        assert_eq!(gc_bind2, &bind_inet_action(SocketType::Stream, 443));
    }

    // Same fd number reused by different unrelated processes resolves independently
    #[test]
    fn same_fd_different_unrelated_processes() {
        let mut actions = vec![];
        let mut state = program_state();

        // Process 1000 opens a stream socket on fd 3
        dispatch(
            &make_socket_inet(1000, "SOCK_STREAM", 3),
            &mut actions,
            &mut state,
        );

        // Process 5000 (unrelated, never cloned from 1000) opens a datagram socket on fd 3
        dispatch(
            &make_socket_inet(5000, "SOCK_DGRAM", 3),
            &mut actions,
            &mut state,
        );

        // Process 1000 binds fd 3 => stream
        dispatch(&make_bind_inet(1000, 3, 80), &mut actions, &mut state);

        let bind1 = actions.last().unwrap();
        assert_eq!(bind1, &bind_inet_action(SocketType::Stream, 80));

        // Process 5000 binds fd 3 => datagram
        dispatch(&make_bind_inet(5000, 3, 8080), &mut actions, &mut state);

        let bind2 = actions.last().unwrap();
        assert_eq!(bind2, &bind_inet_action(SocketType::Datagram, 8080));
    }

    // A thread with its own fd table executes a program, which goes on with it under its leader's PID
    #[test]
    fn thread_exec_fd_table() {
        let thread = Syscall {
            args: vec![Expression::Struct(HashMap::from([(
                "flags".to_owned(),
                binary_or_flags(&["CLONE_VM", "CLONE_FILES", "CLONE_SIGHAND", "CLONE_THREAD"]),
            )]))],
            ..make_clone(1000, 1001, true)
        };
        // Kept open across the exec
        let mut socket = make_socket_inet(1001, "SOCK_DGRAM", 3);
        socket.args[1] = named_symbol("SOCK_DGRAM");
        assert_eq!(
            item_actions([
                call_item(thread),
                call_item(make_unshare_files(1001)),
                call_item(socket),
                TraceItem::Process(ProcessEvent::Superseded {
                    leader_pid: 1000,
                    exec_tid: 1001,
                }),
                call_item(make_bind_inet(1000, 3, 80)),
            ]),
            vec![
                ProgramAction::NetworkActivity(
                    NetworkActivity {
                        af: SocketFamily::Ipv4,
                        socket_type: SocketType::Datagram,
                        kind: NetworkActivityKind::SocketCreation,
                        local_port: None,
                        address: ActivityAddress::None
                    }
                    .into()
                ),
                bind_inet_action(SocketType::Datagram, 80),
            ]
        );
    }

    // A successful exec gives its process its own fd table, a failed one keeps it shared
    #[test]
    fn exec_splits_shared_fd_table() {
        for (exec, parent_type) in [
            (
                make_syscall("execve", vec![buf_expr(b"/x")], 0),
                SocketType::Datagram,
            ),
            (
                make_failed_syscall("execve", vec![buf_expr(b"/x")], "EAGAIN"),
                SocketType::Stream,
            ),
        ] {
            let mut actions = vec![];
            let mut state = program_state();
            dispatch(
                &make_socket_inet(1000, "SOCK_DGRAM", 3),
                &mut actions,
                &mut state,
            );
            dispatch(&make_clone(1000, 2000, true), &mut actions, &mut state);
            dispatch(&Syscall { pid: 2000, ..exec }, &mut actions, &mut state);
            dispatch(
                &make_socket_inet(2000, "SOCK_STREAM", 3),
                &mut actions,
                &mut state,
            );
            dispatch(&make_bind_inet(1000, 3, 80), &mut actions, &mut state);
            assert_eq!(actions.last().unwrap(), &bind_inet_action(parent_type, 80));
        }
    }

    // A thread taking the place of its leader gives it its own fd table, no longer shared with its clone parent
    #[test]
    fn supersede_splits_shared_fd_table() {
        let mut tracker = ProcessFdTracker::default();
        tracker.add_child_proc(1000, 2000, true);
        tracker.add_child_proc(2000, 2001, true);
        tracker.supersede_proc(2000, 2001);
        tracker.add_sock_info(
            2000,
            3,
            SocketInfo {
                socket_type: SocketType::Stream,
                af: SocketAfInfo::Ipv4,
                connected: false,
                label: None,
            },
        );
        assert_eq!(tracker.get_sock_info(1000, 3), None);
    }

    #[test]
    fn dup_fd_replaces_tracked_socket() {
        let info = |connected| SocketInfo {
            socket_type: SocketType::Datagram,
            af: SocketAfInfo::Ipv4,
            connected,
            label: None,
        };
        let mut tracker = ProcessFdTracker::default();
        tracker.add_sock_info(1000, 3, info(false));
        tracker.add_sock_info(1000, 4, info(true));
        tracker.dup_fd(Some((1000, 3)), 1000, 4);
        assert_eq!(tracker.get_sock_info(1000, 4), Some(&info(false)));
    }
}
