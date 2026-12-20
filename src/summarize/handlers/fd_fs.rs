//! Syscall handlers acting on the filesystem entry a descriptor refers to

use std::{
    any::{type_name, type_name_of_val},
    path::{Path, PathBuf},
};

use super::{ExtractArg as _, HandlerError, SyscallHandler, integer_arg, pidfd_pid};
use crate::{
    strace::{Expression, FdMetadata, Syscall},
    summarize::{ProgramState, action::ProgramAction},
};

/// Handler for stat-like syscalls operating on file descriptors
pub(crate) struct StatFdHandler {
    pub fd: usize,
}

impl SyscallHandler for StatFdHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        _state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        if let Some(path) = fd_path(self.fd.extract(sc)?) {
            actions.push(ProgramAction::Read(path));
        }
        Ok(())
    }
}

/// Handler for syscalls changing the attributes of the file of a descriptor
pub(crate) struct FdSetAttributesHandler {
    pub fd: usize,
}

impl SyscallHandler for FdSetAttributesHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        _state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        if let Some(path) = fd_path(self.fd.extract(sc)?) {
            actions.push(ProgramAction::SetAttributes(path));
        }
        Ok(())
    }
}

/// Handler for `ioctl` syscall
pub(crate) struct IoctlHandler {
    pub fd: usize,
    pub request: usize,
    pub arg: usize,
}

impl SyscallHandler for IoctlHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        /// Requests getting a namespace of the process of a pidfd
        const PIDFD_NAMESPACE_REQUESTS: [&str; 10] = [
            "PIDFD_GET_CGROUP_NAMESPACE",
            "PIDFD_GET_IPC_NAMESPACE",
            "PIDFD_GET_MNT_NAMESPACE",
            "PIDFD_GET_NET_NAMESPACE",
            "PIDFD_GET_PID_FOR_CHILDREN_NAMESPACE",
            "PIDFD_GET_PID_NAMESPACE",
            "PIDFD_GET_TIME_FOR_CHILDREN_NAMESPACE",
            "PIDFD_GET_TIME_NAMESPACE",
            "PIDFD_GET_USER_NAMESPACE",
            "PIDFD_GET_UTS_NAMESPACE",
        ];
        /// Requests changing the attributes of the file of the descriptor
        const SET_ATTRIBUTES_REQUESTS: [&str; 7] = [
            "FS_IOC32_SETFLAGS",
            "FS_IOC32_SETVERSION",
            "FS_IOC_ENABLE_VERITY",
            "FS_IOC_FSSETXATTR",
            "FS_IOC_SETFLAGS",
            "FS_IOC_SETVERSION",
            "FS_IOC_SET_ENCRYPTION_POLICY",
        ];
        /// Requests setting the time or parameters of a clock or pulse-per-second source
        const CLOCK_CONTROL_REQUESTS: [&str; 8] = [
            "PPS_KC_BIND",
            "PPS_SETPARAMS",
            "PTP_ENABLE_PPS",
            "PTP_ENABLE_PPS2",
            "RTC_EPOCH_SET",
            "RTC_PARAM_SET",
            "RTC_PLL_SET",
            "RTC_SET_TIME",
        ];
        /// Requests controlling a virtual console
        const VIRTUAL_CONSOLE_CONTROL_REQUESTS: [&str; 31] = [
            // Restricted outside the foreground console
            "GIO_UNIMAP",
            "KDFONTOP",
            "KDKBDREP",
            "KDMKTONE",
            "KDSETKEYCODE",
            "KDSETLED",
            "KDSETMODE",
            "KDSKBDIACR",
            "KDSKBDIACRUC",
            "KDSKBENT",
            "KDSKBLED",
            "KDSKBMODE",
            "KDSKBSENT",
            "KIOCSOUND",
            "PIO_CMAP",
            "PIO_FONT",
            "PIO_FONTRESET",
            "PIO_FONTX",
            "PIO_SCRNMAP",
            "PIO_UNIMAP",
            "PIO_UNIMAPCLR",
            "PIO_UNISCRNMAP",
            "VT_ACTIVATE",
            "VT_LOCKSWITCH",
            "VT_RELDISP",
            "VT_RESIZE",
            "VT_RESIZEX",
            "VT_SETACTIVATE",
            "VT_SETMODE",
            "VT_UNLOCKSWITCH",
            "VT_WAITACTIVE",
        ];
        let request = integer_arg(self.request.extract(sc)?)?;
        if request.is_any_flag_set(&CLOCK_CONTROL_REQUESTS) {
            actions.push(ProgramAction::ControlClock);
        }
        if request.is_flag_set("KDSIGACCEPT") {
            actions.push(ProgramAction::AcceptKeyboardSignal);
        }
        if request.is_any_flag_set(&VIRTUAL_CONSOLE_CONTROL_REQUESTS) {
            actions.push(ProgramAction::ControlVirtualConsole);
        }
        if request.is_any_flag_set(&PIDFD_NAMESPACE_REQUESTS) {
            actions.extend(state.process_inspection(sc.pid, pidfd_pid(self.fd.extract(sc)?)));
        }
        if request.is_any_flag_set(&SET_ATTRIBUTES_REQUESTS)
            && let Some(path) = fd_path(self.fd.extract(sc)?)
        {
            actions.push(ProgramAction::SetAttributes(path));
        }
        // Requests only a pseudo-terminal multiplexer accepts: the multiplexer, and the slave named after the returned
        // index in the directory of the multiplexer or in its `pts` entry, share a mount with their directory
        if request.is_any_flag_set(&["TIOCGPTN", "TIOCGPTPEER"])
            && let Some(path) = fd_path(self.fd.extract(sc)?)
            && let Some(dir) = path.parent().map(Path::to_path_buf)
        {
            if request.is_flag_set("TIOCGPTN") {
                let index = pty_index(self.arg.extract(sc)?)?;
                for slave_dir in [dir.clone(), dir.join("pts")] {
                    actions.push(ProgramAction::RequireSameMount(
                        slave_dir.join(index.to_string()),
                        slave_dir,
                    ));
                }
            }
            actions.push(ProgramAction::RequireSameMount(path, dir));
        }
        Ok(())
    }
}

/// Get the pseudo-terminal index a multiplexer request returned in its argument
fn pty_index(arg: &Expression) -> Result<u32, HandlerError> {
    let values = unpack_expr!(
        arg,
        Expression::Collection {
            complement: false,
            values,
            truncated: false,
        } => values
    );
    let [(None, Expression::Integer(index))] = values.as_slice() else {
        return Err(err_expr_type!(arg));
    };
    index
        .value()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| err_value!(index, u32))
}

/// Get the path of a file descriptor
pub(super) fn fd_path(fd: &Expression) -> Option<PathBuf> {
    // A descriptor path is absolute from the host root, whatever the process root
    match fd.metadata()? {
        FdMetadata::Path(path) => Some(path.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, os::unix};

    use super::*;
    use crate::summarize::{
        action::ProgramAction::{
            AcceptKeyboardSignal, ControlClock, ControlVirtualConsole, RequireSameMount,
        },
        handlers::tests::{
            actions, binary_or_flags, buf_expr, decoded_fd_expr, fd_expr, int_literal,
            make_failed_syscall, make_syscall, named_symbol, summarize_syscall,
        },
    };

    #[test]
    fn stat_fd_handler() {
        let sc = make_syscall("fstat", vec![fd_expr(3, "/etc/passwd")], 0);
        assert_eq!(actions([sc]), [ProgramAction::Read("/etc/passwd".into())]);
    }

    #[test]
    fn stat_fd_handler_no_path() {
        for fd in [
            int_literal(3),
            decoded_fd_expr(3, "UDP:[4951101]"),
            decoded_fd_expr(3, "TCP:[127.0.0.1:41022->127.0.0.2:54817]"),
            decoded_fd_expr(
                3,
                r#"UNIX-STREAM:[4913849->4913848,"\x2f\x74\x6d\x70\x2f\x73"]"#,
            ),
            decoded_fd_expr(3, "L2TP/IP:[4951101]"),
            fd_expr(3, "anon_inode:[eventfd]"),
            decoded_fd_expr(3, "pid:24996"),
        ] {
            assert_eq!(
                summarize_syscall(make_syscall("fstat", vec![fd], 0)),
                [ProgramAction::Syscalls(["fstat".into()].into())]
            );
        }
    }

    #[test]
    fn stat_fd_handler_symlink() {
        // A descriptor opened on a symlink without following it designates the symlink
        let temp_dir = tempfile::tempdir().unwrap();
        let link = temp_dir.path().join("link");
        unix::fs::symlink("target", &link).unwrap();
        assert_eq!(
            summarize_syscall(make_syscall("fstat", vec![fd_expr(3, &link)], 0)),
            vec![
                ProgramAction::Read(link),
                ProgramAction::Syscalls(["fstat".into()].into()),
            ]
        );
    }

    #[test]
    fn fd_attribute_changes_set_fd_path_attributes() {
        let _ = simple_logger::SimpleLogger::new().init();

        // Descriptor of a file opened read-only
        let fd = fd_expr(3, "/var/lib/test");
        let ioctl =
            |request, arg| make_syscall("ioctl", vec![fd.clone(), named_symbol(request), arg], 0);
        for sc in [
            make_syscall("fchmod", vec![fd.clone(), int_literal(0o640)], 0),
            make_syscall(
                "fchown",
                vec![fd.clone(), int_literal(0), int_literal(0)],
                0,
            ),
            make_syscall(
                "fchown32",
                vec![fd.clone(), int_literal(0), int_literal(0)],
                0,
            ),
            make_syscall(
                "fsetxattr",
                vec![
                    fd.clone(),
                    buf_expr(b"user.test"),
                    buf_expr(b"x"),
                    int_literal(1),
                    int_literal(0),
                ],
                0,
            ),
            // Failing with ENODATA on an absent attribute, after the mount write check
            make_failed_syscall(
                "fremovexattr",
                vec![fd.clone(), buf_expr(b"user.absent")],
                "ENODATA",
            ),
            ioctl(
                "FS_IOC_SETFLAGS",
                Expression::Collection {
                    complement: false,
                    values: vec![(None, int_literal(0))],
                    truncated: false,
                },
            ),
            ioctl(
                "FS_IOC_FSSETXATTR",
                Expression::Struct(HashMap::from([("fsx_xflags".to_owned(), int_literal(0))])),
            ),
            ioctl(
                "FS_IOC_SETVERSION",
                buf_expr(b"\x00\x00\x00\x00\x00\x00\x00\x00"),
            ),
            ioctl(
                "FS_IOC32_SETFLAGS",
                Expression::Collection {
                    complement: false,
                    values: vec![(None, int_literal(0))],
                    truncated: false,
                },
            ),
            ioctl("FS_IOC32_SETVERSION", buf_expr(b"\x00\x00\x00\x00")),
            ioctl("FS_IOC_ENABLE_VERITY", int_literal(0x7ffd_0e48_4cc0)),
            ioctl(
                "FS_IOC_SET_ENCRYPTION_POLICY",
                int_literal(0x7ffd_0e48_4cc0),
            ),
        ] {
            let name = sc.name.clone();
            assert_eq!(
                summarize_syscall(sc),
                vec![
                    ProgramAction::SetAttributes("/var/lib/test".into()),
                    ProgramAction::Syscalls([name].into()),
                ]
            );
        }
    }

    #[test]
    fn fd_reads_read_fd_path() {
        let _ = simple_logger::SimpleLogger::new().init();

        let fd = fd_expr(3, "/var/lib/test");
        for name in ["fstat", "fstat64", "getdents", "oldfstat", "readdir"] {
            let sc = make_syscall(
                name,
                vec![fd.clone(), Expression::Struct(HashMap::new())],
                0,
            );
            assert_eq!(
                summarize_syscall(sc),
                vec![
                    ProgramAction::Read("/var/lib/test".into()),
                    ProgramAction::Syscalls([name.into()].into()),
                ]
            );
        }
    }

    #[test]
    fn pseudo_fd_paths_ignored() {
        let _ = simple_logger::SimpleLogger::new().init();

        let memfd = fd_expr(4, "/memfd:review");
        for sc in [
            make_syscall(
                "fchmod",
                vec![fd_expr(3, "pipe:[123]"), int_literal(0o600)],
                0,
            ),
            make_syscall("fchmod", vec![memfd.clone(), int_literal(0o600)], 0),
            make_syscall(
                "mmap",
                vec![
                    named_symbol("NULL"),
                    int_literal(4096),
                    binary_or_flags(&["PROT_READ", "PROT_EXEC"]),
                    named_symbol("MAP_SHARED"),
                    memfd,
                    int_literal(0),
                ],
                0x7f00_0000_0000,
            ),
        ] {
            let name = sc.name.clone();
            assert_eq!(
                summarize_syscall(sc),
                vec![ProgramAction::Syscalls([name].into())]
            );
        }
    }

    #[test]
    fn ioctl_requests() {
        let _ = simple_logger::SimpleLogger::new().init();

        for (device, request, action) in [
            ("/dev/rtc0", "RTC_SET_TIME", Some(ControlClock)),
            ("/dev/rtc0", "RTC_EPOCH_SET", Some(ControlClock)),
            ("/dev/rtc0", "RTC_PARAM_SET", Some(ControlClock)),
            ("/dev/rtc0", "RTC_PLL_SET", Some(ControlClock)),
            ("/dev/rtc0", "RTC_ALM_SET", None),
            ("/dev/rtc0", "RTC_WKALM_SET", None),
            ("/dev/pps0", "PPS_SETPARAMS", Some(ControlClock)),
            ("/dev/pps0", "PPS_KC_BIND", Some(ControlClock)),
            ("/dev/pps0", "PPS_GETPARAMS", None),
            ("/dev/ptp0", "PTP_ENABLE_PPS", Some(ControlClock)),
            ("/dev/ptp0", "PTP_ENABLE_PPS2", Some(ControlClock)),
            ("/dev/ptp0", "PTP_CLOCK_GETCAPS", None),
            ("/dev/tty0", "KDSIGACCEPT", Some(AcceptKeyboardSignal)),
            ("/dev/tty0", "KIOCSOUND", Some(ControlVirtualConsole)),
            ("/dev/tty0", "KDSKBENT", Some(ControlVirtualConsole)),
            ("/dev/tty0", "VT_ACTIVATE", Some(ControlVirtualConsole)),
            ("/dev/tty0", "GIO_UNIMAP", Some(ControlVirtualConsole)),
            ("/dev/tty0", "KDGKBMODE", None),
            ("/dev/pts/0", "TCGETS", None),
            (
                "/dev/ptmx",
                "TIOCGPTPEER",
                Some(RequireSameMount("/dev/ptmx".into(), "/dev".into())),
            ),
            (
                "/srv/jail/dev/mux",
                "TIOCGPTPEER",
                Some(RequireSameMount(
                    "/srv/jail/dev/mux".into(),
                    "/srv/jail/dev".into(),
                )),
            ),
            ("/dev/ptmx", "TIOCSPTLCK", None),
        ] {
            let args = vec![fd_expr(3, device), named_symbol(request), int_literal(0)];
            let mut expected: Vec<_> = action.into_iter().collect();
            expected.push(ProgramAction::Syscalls(["ioctl".into()].into()));
            assert_eq!(summarize_syscall(make_syscall("ioctl", args, 0)), expected);
        }
    }

    #[test]
    fn ioctl_pty_index_slave_same_mount() {
        let _ = simple_logger::SimpleLogger::new().init();

        let index = Expression::Collection {
            complement: false,
            values: vec![(None, int_literal(3))],
            truncated: false,
        };
        let same_mount_as_parent = |path: &str| {
            RequireSameMount(path.into(), Path::new(path).parent().unwrap().to_owned())
        };
        for (mux, sibling, nested) in [
            ("/dev/ptmx", "/dev/3", "/dev/pts/3"),
            ("/dev/pts/ptmx", "/dev/pts/3", "/dev/pts/pts/3"),
        ] {
            let args = vec![fd_expr(7, mux), named_symbol("TIOCGPTN"), index.clone()];
            assert_eq!(
                summarize_syscall(make_syscall("ioctl", args, 0)),
                [
                    same_mount_as_parent(sibling),
                    same_mount_as_parent(nested),
                    same_mount_as_parent(mux),
                    ProgramAction::Syscalls(["ioctl".into()].into()),
                ],
            );
        }
    }

    #[test]
    fn pty_index_invalid_output() {
        let collection = |values: &[i64]| Expression::Collection {
            complement: false,
            values: values.iter().map(|&v| (None, int_literal(v))).collect(),
            truncated: false,
        };
        for arg in [int_literal(3), collection(&[3, 4])] {
            assert!(matches!(
                pty_index(&arg),
                Err(HandlerError::ExpressionTypeMismatch { .. })
            ));
        }
        for value in [-1, 1 << 32] {
            assert!(matches!(
                pty_index(&collection(&[value])),
                Err(HandlerError::ValueInterpretationFailed { .. })
            ));
        }
    }
}
