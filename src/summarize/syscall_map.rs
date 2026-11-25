//! Syscall handlers by syscall name

use super::{
    action::ProgramAction,
    handlers::{
        AccessHandler, ChdirHandler, Clone3Handler, DupHandler, DupQualifier, EpollCtlHandler,
        ExecHandler, FanotifyMarkHandler, FdOrPath, FdSetAttributesHandler, FollowSymlink,
        ForkHandler, IoctlHandler, KillHandler, LinkHandler, MemfdCreateHandler, MknodHandler,
        MmapHandler, MountHandler, NetworkHandler, OpenHandler, PathHandler, PathPairHandler,
        PidfdSendSignalHandler, QuotactlHandler, RemoveHandler, RenameHandler, SetSchedulerHandler,
        SetsockoptHandler, ShmAtHandler, ShmCtlHandler, SockaddrArg, SocketHandler, StatFdHandler,
        SyscallHandler, TimerHandler, UnshareHandler, write_path_action,
    },
};

//
// For some reference on syscalls, see:
// - https://man7.org/linux/man-pages/man2/syscalls.2.html
// - https://filippo.io/linux-syscall-table/
// - https://linasm.sourceforge.net/docs/syscalls/filesystem.php
//
// Keys are in alphabetical order. Consecutive related syscalls with the same handler share an entry, as do 32-bit
// ABI names with their 64-bit call, the only names out of alphabetical order
//
pub(super) static SYSCALL_MAP: phf::Map<&'static str, &'static dyn SyscallHandler> = phf::phf_map! {
    "accept" | "accept4" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::Sockaddr(1) },
    "access" => &AccessHandler {
        path: PathHandler::following(0, ProgramAction::Read),
        mode: 1,
    },
    "acct" => &PathHandler::following(0, write_path_action),
    "bind" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::Sockaddr(1) },
    "chdir" => &ChdirHandler {
        path: FdOrPath::Path(0),
    },
    "chmod" | "chown" | "chown32" => &PathHandler::following(0, ProgramAction::SetAttributes),
    "chroot" => &PathHandler::following(0, ProgramAction::Read),
    "clock_nanosleep" | "clock_nanosleep_time64" => &TimerHandler { clockid: 0 },
    // Note: strace decodes clone's arguments as a struct, like clone3
    "clone" | "clone3" => &Clone3Handler { args: 0 },
    "connect" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::Sockaddr(1) },
    "creat" => &OpenHandler {
        relfd: None,
        path: 0,
        flags: None,
    },
    "dup" | "dup2" | "dup3" => &DupHandler { fd: 0, qualifier: None },
    "epoll_ctl" => &EpollCtlHandler { op: 1, event: 3 },
    "execve" => &ExecHandler {
        relfd: None,
        path: 0,
    },
    "execveat" => &ExecHandler {
        relfd: Some(0),
        path: 1,
    },
    "faccessat" => &AccessHandler {
        path: PathHandler {
            relfd: Some(0),
            path: 1,
            follow: FollowSymlink::Always,
            action: ProgramAction::Read,
        },
        mode: 2,
    },
    "faccessat2" => &AccessHandler {
        path: PathHandler {
            relfd: Some(0),
            path: 1,
            follow: FollowSymlink::UnlessNoFollowFlag(3, "AT_SYMLINK_NOFOLLOW"),
            action: ProgramAction::Read,
        },
        mode: 2,
    },
    "fanotify_mark" => &FanotifyMarkHandler {
        path: PathHandler {
            relfd: Some(3),
            path: 4,
            follow: FollowSymlink::UnlessNoFollowFlag(1, "FAN_MARK_DONT_FOLLOW"),
            action: ProgramAction::Read,
        },
        flags: 1,
    },
    "fchdir" => &ChdirHandler {
        path: FdOrPath::Fd(0),
    },
    "fchmod" => &FdSetAttributesHandler { fd: 0 },
    "fchmodat" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::Always,
        action: ProgramAction::SetAttributes,
    },
    "fchmodat2" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(3, "AT_SYMLINK_NOFOLLOW"),
        action: ProgramAction::SetAttributes,
    },
    "fchown" | "fchown32" => &FdSetAttributesHandler { fd: 0 },
    "fchownat" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(4, "AT_SYMLINK_NOFOLLOW"),
        action: ProgramAction::SetAttributes,
    },
    "fcntl" | "fcntl64" => &DupHandler { fd: 0, qualifier: Some(DupQualifier::FcntlCmd(1)) },
    "file_getattr" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(4, "AT_SYMLINK_NOFOLLOW"),
        action: ProgramAction::Read,
    },
    "file_setattr" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(4, "AT_SYMLINK_NOFOLLOW"),
        action: ProgramAction::SetAttributes,
    },
    "fork" => &ForkHandler,
    "fremovexattr" | "fsetxattr" => &FdSetAttributesHandler { fd: 0 },
    "fspick" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(2, "FSPICK_SYMLINK_NOFOLLOW"),
        action: ProgramAction::Read,
    },
    "fstat" | "fstat64" | "oldfstat" => &StatFdHandler { fd: 0 },
    "futimesat" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::Always,
        action: ProgramAction::SetAttributes,
    },
    "getdents" | "readdir" => &StatFdHandler { fd: 0 },
    "getxattr" => &PathHandler::following(0, ProgramAction::Read),
    "getxattrat" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(2, "AT_SYMLINK_NOFOLLOW"),
        action: ProgramAction::Read,
    },
    "inotify_add_watch" => &PathHandler {
        relfd: None,
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(2, "IN_DONT_FOLLOW"),
        action: ProgramAction::Read,
    },
    "ioctl" => &IoctlHandler { fd: 0, request: 1 },
    "kill" => &KillHandler { pid: 0, sig: 1 },
    "lchown" | "lchown32" => &PathHandler {
        relfd: None,
        path: 0,
        follow: FollowSymlink::OnTrailingSlash,
        action: ProgramAction::SetAttributes,
    },
    "lgetxattr" => &PathHandler {
        relfd: None,
        path: 0,
        follow: FollowSymlink::OnTrailingSlash,
        action: ProgramAction::Read,
    },
    "link" => &LinkHandler {
        old: PathHandler {
            relfd: None,
            path: 0,
            follow: FollowSymlink::OnTrailingSlash,
            action: ProgramAction::Read,
        },
        new: PathHandler {
            relfd: None,
            path: 1,
            follow: FollowSymlink::Never,
            action: ProgramAction::Create,
        },
    },
    "linkat" => &LinkHandler {
        old: PathHandler {
            relfd: Some(0),
            path: 1,
            follow: FollowSymlink::IfFollowFlag(4, "AT_SYMLINK_FOLLOW"),
            action: ProgramAction::Read,
        },
        new: PathHandler {
            relfd: Some(2),
            path: 3,
            follow: FollowSymlink::Never,
            action: ProgramAction::Create,
        },
    },
    "listxattr" => &PathHandler::following(0, ProgramAction::Read),
    "listxattrat" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(2, "AT_SYMLINK_NOFOLLOW"),
        action: ProgramAction::Read,
    },
    "llistxattr" => &PathHandler {
        relfd: None,
        path: 0,
        follow: FollowSymlink::OnTrailingSlash,
        action: ProgramAction::Read,
    },
    "lremovexattr" | "lsetxattr" => &PathHandler {
        relfd: None,
        path: 0,
        follow: FollowSymlink::OnTrailingSlash,
        action: ProgramAction::SetAttributes,
    },
    "lstat" | "lstat64" | "oldlstat" => &PathHandler::following(0, ProgramAction::Read),
    "memfd_create" => &MemfdCreateHandler { flags: 1 },
    "mkdir" => &PathHandler {
        relfd: None,
        path: 0,
        follow: FollowSymlink::Never,
        action: ProgramAction::Create,
    },
    "mkdirat" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::Never,
        action: ProgramAction::Create,
    },
    "mknod" => &MknodHandler {
        path: PathHandler {
            relfd: None,
            path: 0,
            follow: FollowSymlink::Never,
            action: ProgramAction::Create,
        },
        mode: 1,
    },
    "mknodat" => &MknodHandler {
        path: PathHandler {
            relfd: Some(0),
            path: 1,
            follow: FollowSymlink::Never,
            action: ProgramAction::Create,
        },
        mode: 2,
    },
    "mmap" | "mmap2" => &MmapHandler {
        prot: 2,
        flags: Some(3),
        fd: Some(4),
    },
    "mount" => &MountHandler {
        source: PathHandler::following(0, ProgramAction::Read),
        target: PathHandler::following(1, ProgramAction::Read),
        flags: 3,
    },
    "mount_setattr" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(2, "AT_SYMLINK_NOFOLLOW"),
        action: ProgramAction::Read,
    },
    "move_mount" => &PathPairHandler {
        paths: [
            PathHandler {
                relfd: Some(0),
                path: 1,
                follow: FollowSymlink::IfFollowFlag(4, "MOVE_MOUNT_F_SYMLINKS"),
                action: ProgramAction::Read,
            },
            PathHandler {
                relfd: Some(2),
                path: 3,
                follow: FollowSymlink::IfFollowFlag(4, "MOVE_MOUNT_T_SYMLINKS"),
                action: ProgramAction::Read,
            },
        ],
    },
    "mprotect" => &MmapHandler {
        prot: 2,
        flags: None,
        fd: None,
    },
    "name_to_handle_at" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::IfFollowFlag(4, "AT_SYMLINK_FOLLOW"),
        action: ProgramAction::Read,
    },
    "newfstatat" | "fstatat64" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::Always,
        action: ProgramAction::Read,
    },
    "open" => &OpenHandler {
        relfd: None,
        path: 0,
        flags: Some(1),
    },
    "open_tree" | "open_tree_attr" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(2, "AT_SYMLINK_NOFOLLOW"),
        action: ProgramAction::Read,
    },
    "openat" | "openat2" => &OpenHandler {
        relfd: Some(0),
        path: 1,
        flags: Some(2),
    },
    "pidfd_getfd" => &DupHandler { fd: 1, qualifier: Some(DupQualifier::Pidfd(0)) },
    "pidfd_send_signal" => &PidfdSendSignalHandler { pidfd: 0, sig: 1, flags: 3 },
    "pivot_root" => &PathPairHandler {
        paths: [
            PathHandler::following(0, ProgramAction::Read),
            PathHandler::following(1, ProgramAction::Read),
        ],
    },
    "pkey_mprotect" => &MmapHandler {
        prot: 2,
        flags: None,
        fd: None,
    },
    "preadv2" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::None },
    "quotactl" => &QuotactlHandler {
        cmd: 0,
        device: PathHandler::following(1, ProgramAction::Read),
        quota_file: PathHandler::following(3, ProgramAction::Read),
    },
    "read" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::None },
    "readlink" => &PathHandler {
        relfd: None,
        path: 0,
        follow: FollowSymlink::OnTrailingSlash,
        action: ProgramAction::Read,
    },
    "readlinkat" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::OnTrailingSlash,
        action: ProgramAction::Read,
    },
    "readv" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::None },
    "recv" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::None },
    "recvfrom" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::Sockaddr(4) },
    "recvmmsg" | "recvmmsg_time64" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::MmsgHdrs(1) },
    "recvmsg" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::MsgHdr(1) },
    "removexattr" => &PathHandler::following(0, ProgramAction::SetAttributes),
    "removexattrat" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(2, "AT_SYMLINK_NOFOLLOW"),
        action: ProgramAction::SetAttributes,
    },
    "rename" => &RenameHandler {
        relfd_src: None,
        path_src: 0,
        relfd_dst: None,
        path_dst: 1,
        flags: None,
    },
    "renameat" => &RenameHandler {
        relfd_src: Some(0),
        path_src: 1,
        relfd_dst: Some(2),
        path_dst: 3,
        flags: None,
    },
    "renameat2" => &RenameHandler {
        relfd_src: Some(0),
        path_src: 1,
        relfd_dst: Some(2),
        path_dst: 3,
        flags: Some(4),
    },
    "rmdir" => &RemoveHandler {
        path: PathHandler {
            relfd: None,
            path: 0,
            follow: FollowSymlink::Never,
            action: ProgramAction::Remove,
        },
    },
    "rt_sigqueueinfo" => &KillHandler { pid: 0, sig: 1 },
    "rt_tgsigqueueinfo" => &KillHandler { pid: 1, sig: 2 },
    "sched_setscheduler" => &SetSchedulerHandler { policy: 1 },
    "sendfile" | "sendfile64" => &NetworkHandler { fd: 1, sockaddr: SockaddrArg::None },
    "sendmmsg" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::MmsgHdrs(1) },
    "sendmsg" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::MsgHdr(1) },
    "sendto" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::Sockaddr(4) },
    "setsockopt" => &SetsockoptHandler {
        fd: 0,
        level: 1,
        optname: 2,
        optval: 3,
    },
    "setxattr" => &PathHandler::following(0, ProgramAction::SetAttributes),
    "setxattrat" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(2, "AT_SYMLINK_NOFOLLOW"),
        action: ProgramAction::SetAttributes,
    },
    "shmat" => &ShmAtHandler { flags: 2 },
    "shmctl" => &ShmCtlHandler { op: 1 },
    "socket" => &SocketHandler { af: 0, flags: 1 },
    "splice" => &NetworkHandler { fd: 0, sockaddr: SockaddrArg::None },
    "stat" | "stat64" | "oldstat" => &PathHandler::following(0, ProgramAction::Read),
    "statfs" | "statfs64" => &PathHandler::following(0, ProgramAction::Read),
    "statx" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(2, "AT_SYMLINK_NOFOLLOW"),
        action: ProgramAction::Read,
    },
    "swapoff" | "swapon" => &PathHandler::following(0, write_path_action),
    "symlink" => &PathHandler {
        relfd: None,
        path: 1,
        follow: FollowSymlink::Never,
        action: ProgramAction::Create,
    },
    "symlinkat" => &PathHandler {
        relfd: Some(1),
        path: 2,
        follow: FollowSymlink::Never,
        action: ProgramAction::Create,
    },
    "tgkill" => &KillHandler { pid: 1, sig: 2 },
    "timer_create" | "timerfd_create" => &TimerHandler { clockid: 0 },
    "tkill" => &KillHandler { pid: 0, sig: 1 },
    "truncate" | "truncate64" => &PathHandler::following(0, ProgramAction::Write),
    // 32-bit call without flags
    "umount" => &PathHandler::following(0, ProgramAction::Read),
    "umount2" => &PathHandler {
        relfd: None,
        path: 0,
        follow: FollowSymlink::UnlessNoFollowFlag(1, "UMOUNT_NOFOLLOW"),
        action: ProgramAction::Read,
    },
    "unlink" => &RemoveHandler {
        path: PathHandler {
            relfd: None,
            path: 0,
            follow: FollowSymlink::Never,
            action: ProgramAction::Remove,
        },
    },
    "unlinkat" => &RemoveHandler {
        path: PathHandler {
            relfd: Some(0),
            path: 1,
            follow: FollowSymlink::Never,
            action: ProgramAction::Remove,
        },
    },
    "unshare" => &UnshareHandler { flags: 0 },
    "utime" => &PathHandler::following(0, ProgramAction::SetAttributes),
    "utimensat" | "utimensat_time64" => &PathHandler {
        relfd: Some(0),
        path: 1,
        follow: FollowSymlink::UnlessNoFollowFlag(3, "AT_SYMLINK_NOFOLLOW"),
        action: ProgramAction::SetAttributes,
    },
    "utimes" => &PathHandler::following(0, ProgramAction::SetAttributes),
    "vfork" => &ForkHandler,
};
