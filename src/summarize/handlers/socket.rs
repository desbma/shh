//! Socket descriptor and option syscall handlers

use std::{
    any::{type_name, type_name_of_val},
    os::fd::RawFd,
};

use super::{ExtractArg as _, HandlerError, SyscallHandler, fd_label, fd_number, pidfd_pid};
use crate::{
    strace::{Expression, IntegerExpression, IntegerExpressionValue, NamedSymbol, Syscall},
    summarize::{
        ProgramState,
        action::{
            ActivityAddress, NetworkActivity, NetworkActivityKind, ProgramAction, SocketFamily,
            SocketType,
        },
        fd::{SocketAfInfo, SocketInfo},
    },
};

/// Handler for socket syscall
pub(crate) struct SocketHandler {
    pub af: usize,
    pub flags: usize,
}

impl SyscallHandler for SocketHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let af_expr = self.af.extract(sc)?;
        let flags = self.flags.extract(sc)?;

        let af_name = unpack_expr!(
            af_expr,
            Expression::Integer(IntegerExpression {
                value: IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(af_name)),
                ..
            }) => af_name
        );
        let Ok(af) = af_name.parse::<SocketFamily>();

        let flags =
            unpack_expr!(flags, Expression::Integer(IntegerExpression { value, .. }) => value)
                .flags();
        let type_flag = flags
            .iter()
            .find(|f| f.starts_with("SOCK_"))
            .ok_or_else(|| err_value!(flags, SocketType))?;
        let Ok(socket_type) = type_flag.parse::<SocketType>();
        let Some(ret_val) = &sc.ret_val else {
            return Ok(());
        };
        let ret_fd = ret_val.value().ok_or_else(|| err_value!(sc.ret_val, i64))?;

        if ret_fd != -1 {
            let fd =
                TryInto::<RawFd>::try_into(ret_fd).map_err(|_| err_value!(ret_fd, i64 => RawFd))?;
            let metadata = ret_val.metadata.as_deref();
            state.proc_fd.add_sock_info(
                sc.pid,
                fd,
                SocketInfo {
                    socket_type: socket_type.clone(),
                    af: af.clone().into(),
                    connected: false,
                    label: metadata.map(|m| fd_label(m).to_vec()),
                },
            );
            if let Some(metadata) = metadata {
                state.proc_fd.register_metadata(sc.pid, fd, metadata);
            }
        }

        actions.push(ProgramAction::NetworkActivity(
            NetworkActivity {
                af,
                socket_type,
                kind: NetworkActivityKind::SocketCreation,
                local_port: None,
                address: ActivityAddress::None,
            }
            .into(),
        ));
        Ok(())
    }
}

/// Argument index qualifying a descriptor copy
pub(crate) enum DupQualifier {
    /// Index of the `fcntl` command argument
    FcntlCmd(usize),
    /// Index of the pidfd argument
    Pidfd(usize),
}

/// Handler for syscalls duplicating a descriptor
pub(crate) struct DupHandler {
    pub fd: usize,
    pub qualifier: Option<DupQualifier>,
}

impl SyscallHandler for DupHandler {
    fn handle(
        &self,
        sc: &Syscall,
        _actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let new_fd = match sc.ret_val.as_ref().and_then(IntegerExpression::value) {
            Some(fd) if fd >= 0 => fd,
            _ => return Ok(()),
        };
        let old_pid = match &self.qualifier {
            Some(DupQualifier::FcntlCmd(cmd)) => {
                let cmd = unpack_expr!(
                    cmd.extract(sc)?,
                    Expression::Integer(IntegerExpression { value, .. }) => value
                );
                if !cmd.is_any_flag_set(&["F_DUPFD", "F_DUPFD_CLOEXEC"]) {
                    return Ok(());
                }
                Some(sc.pid)
            }
            Some(DupQualifier::Pidfd(pidfd)) => pidfd_pid(pidfd.extract(sc)?)?,
            None => Some(sc.pid),
        };
        let old_fd = fd_number(self.fd.extract(sc)?)?;
        let new_fd = RawFd::try_from(new_fd).map_err(|_| err_value!(new_fd, i64 => RawFd))?;
        state
            .proc_fd
            .dup_fd(old_pid.map(|pid| (pid, old_fd)), sc.pid, new_fd);
        Ok(())
    }
}

/// Handler for setsockopt syscalls to track `IPV6_V6ONLY` option
pub(crate) struct SetsockoptHandler {
    pub fd: usize,
    pub level: usize,
    pub optname: usize,
    pub optval: usize,
}

impl SyscallHandler for SetsockoptHandler {
    fn handle(
        &self,
        sc: &Syscall,
        _actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        if !sc.is_successful() {
            return Ok(());
        }

        let fd = self.fd.extract(sc)?;
        let level = self.level.extract(sc)?;
        let optname = self.optname.extract(sc)?;
        let optval = self.optval.extract(sc)?;

        // Only handle SOL_IPV6 + IPV6_V6ONLY
        let is_v6only = matches!(
            (level, optname),
            (
                Expression::Integer(IntegerExpression {
                    value: IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(l)),
                    ..
                }),
                Expression::Integer(IntegerExpression {
                    value: IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(o)),
                    ..
                }),
            ) if l == "SOL_IPV6" && o == "IPV6_V6ONLY"
        );
        if !is_v6only {
            return Ok(());
        }

        // Extract fd value
        let fd_raw = fd_number(fd)?;

        // Extract optval from collection like [0] or [1]
        let values = unpack_expr!(
            optval,
            Expression::Collection {
                complement: false,
                values,
                ..
            } => values
        );
        let val = if let Some(Expression::Integer(IntegerExpression { value, .. })) =
            values.first().map(|(_, e)| e)
        {
            value.value()
        } else {
            None
        };
        let Some(val) = val else {
            return Err(err_expr_type!(optval));
        };

        // Update socket info if known and IPv6
        if let Some(SocketInfo {
            af: SocketAfInfo::Ipv6 { v6only },
            label,
            ..
        }) = state.proc_fd.get_sock_info_mut(sc.pid, fd_raw)
            // Another socket may reuse the descriptor number of a closed one
            && label.as_deref() == fd.metadata().map(fd_label)
        {
            *v6only = Some(val != 0);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, net::IpAddr, num::NonZeroU16};

    use nix::libc::pid_t;

    use super::*;
    use crate::{
        strace::SyscallItem,
        summarize::{
            LocalPort,
            fd::ProcessFdTracker,
            handlers::tests::{
                binary_or_flags, bind_inet_action, buf_expr, fd_expr, int_literal, make_bind_inet,
                make_socket_inet, make_syscall, named_symbol,
            },
            program_state, summarize,
        },
    };

    #[test]
    fn socket_handler_stream() {
        let handler = SocketHandler { af: 0, flags: 1 };
        let sc = make_syscall(
            "socket",
            vec![
                named_symbol("AF_INET"),
                binary_or_flags(&["SOCK_STREAM", "SOCK_CLOEXEC"]),
            ],
            3,
        );
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(result.is_ok());
        assert_eq!(
            state.proc_fd.get_sock_info(1000, 3),
            Some(SocketInfo {
                socket_type: SocketType::Stream,
                af: SocketAfInfo::Ipv4,
                connected: false,
                label: None,
            })
            .as_ref()
        );
        assert_eq!(
            actions,
            vec![ProgramAction::NetworkActivity(
                NetworkActivity {
                    af: SocketFamily::Ipv4,
                    socket_type: SocketType::Stream,
                    kind: NetworkActivityKind::SocketCreation,
                    local_port: None,
                    address: ActivityAddress::None
                }
                .into()
            )]
        );
    }

    #[test]
    fn socket_handler_datagram() {
        let handler = SocketHandler { af: 0, flags: 1 };
        let sc = make_syscall(
            "socket",
            vec![
                named_symbol("AF_INET6"),
                binary_or_flags(&["SOCK_DGRAM", "SOCK_CLOEXEC"]),
            ],
            5,
        );
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(result.is_ok());
        assert_eq!(
            state.proc_fd.get_sock_info(1000, 5),
            Some(SocketInfo {
                socket_type: SocketType::Datagram,
                af: SocketAfInfo::Ipv6 { v6only: None },
                connected: false,
                label: None,
            })
            .as_ref()
        );
        assert_eq!(
            actions,
            vec![ProgramAction::NetworkActivity(
                NetworkActivity {
                    af: SocketFamily::Ipv6,
                    socket_type: SocketType::Datagram,
                    kind: NetworkActivityKind::SocketCreation,
                    local_port: None,
                    address: ActivityAddress::None
                }
                .into()
            )]
        );
    }

    #[test]
    fn socket_handler_bad_af() {
        let handler = SocketHandler { af: 0, flags: 1 };
        let sc = make_syscall(
            "socket",
            vec![int_literal(999), binary_or_flags(&["SOCK_STREAM"])],
            -1,
        );
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::ExpressionTypeMismatch { .. })
        ));
        assert_eq!(state.proc_fd, ProcessFdTracker::default());
        assert!(actions.is_empty());
    }

    #[test]
    fn socket_handler_bad_flags() {
        let handler = SocketHandler { af: 0, flags: 1 };
        let sc = make_syscall(
            "socket",
            vec![named_symbol("AF_INET"), buf_expr(b"invalid")],
            -1,
        );
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::ExpressionTypeMismatch { .. })
        ));
        assert_eq!(state.proc_fd, ProcessFdTracker::default());
        assert!(actions.is_empty());
    }

    #[test]
    fn socket_handler_no_sock_flag() {
        let handler = SocketHandler { af: 0, flags: 1 };
        let sc = make_syscall("socket", vec![named_symbol("AF_INET"), int_literal(0)], -1);
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::ValueInterpretationFailed { .. })
        ));
        assert_eq!(state.proc_fd, ProcessFdTracker::default());
        assert!(actions.is_empty());
    }

    #[test]
    fn socket_handler_bad_socket_type() {
        let handler = SocketHandler { af: 0, flags: 1 };
        let sc = make_syscall("socket", vec![named_symbol("AF_INET"), int_literal(123)], 3);
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::ValueInterpretationFailed { .. })
        ));
        assert_eq!(state.proc_fd, ProcessFdTracker::default());
        assert!(actions.is_empty());
    }

    // Helper to create an IPv6 stream socket in state for a given fd
    fn setup_ipv6_socket(state: &mut ProgramState, fd: RawFd) {
        state.proc_fd.add_sock_info(
            1000,
            fd,
            SocketInfo {
                socket_type: SocketType::Stream,
                af: SocketAfInfo::Ipv6 { v6only: None },
                connected: false,
                label: None,
            },
        );
    }

    // Helper to create a setsockopt syscall
    fn make_setsockopt(fd: i64, level: &str, optname: &str, optval: i64) -> Syscall {
        make_syscall(
            "setsockopt",
            vec![
                int_literal(fd),
                named_symbol(level),
                named_symbol(optname),
                Expression::Collection {
                    complement: false,
                    values: vec![(None, int_literal(optval))],
                    truncated: false,
                },
                int_literal(4),
            ],
            0,
        )
    }

    #[test]
    fn setsockopt_v6only_set() {
        let handler = SetsockoptHandler {
            fd: 0,
            level: 1,
            optname: 2,
            optval: 3,
        };
        let mut state = program_state();
        setup_ipv6_socket(&mut state, 3);

        let sc = make_setsockopt(3, "SOL_IPV6", "IPV6_V6ONLY", 1);
        let mut actions = vec![];
        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(result.is_ok());
        assert_eq!(
            state.proc_fd.get_sock_info(1000, 3),
            Some(SocketInfo {
                socket_type: SocketType::Stream,
                af: SocketAfInfo::Ipv6 { v6only: Some(true) },
                connected: false,
                label: None,
            })
            .as_ref()
        );
        assert!(actions.is_empty());
    }

    #[test]
    fn setsockopt_v6only_clear() {
        let handler = SetsockoptHandler {
            fd: 0,
            level: 1,
            optname: 2,
            optval: 3,
        };
        let mut state = program_state();
        setup_ipv6_socket(&mut state, 3);

        let sc = make_setsockopt(3, "SOL_IPV6", "IPV6_V6ONLY", 0);
        let mut actions = vec![];
        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(result.is_ok());
        assert_eq!(
            state.proc_fd.get_sock_info(1000, 3),
            Some(SocketInfo {
                socket_type: SocketType::Stream,
                af: SocketAfInfo::Ipv6 {
                    v6only: Some(false)
                },
                connected: false,
                label: None,
            })
            .as_ref()
        );
        assert!(actions.is_empty());
    }

    #[test]
    fn setsockopt_non_ipv6_ignored() {
        let handler = SetsockoptHandler {
            fd: 0,
            level: 1,
            optname: 2,
            optval: 3,
        };
        let mut state = program_state();
        setup_ipv6_socket(&mut state, 3);

        let sc = make_setsockopt(3, "SOL_SOCKET", "SO_REUSEADDR", 1);
        let mut actions = vec![];
        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(result.is_ok());
        // v6only should remain None (unchanged)
        assert_eq!(
            state.proc_fd.get_sock_info(1000, 3),
            Some(SocketInfo {
                socket_type: SocketType::Stream,
                af: SocketAfInfo::Ipv6 { v6only: None },
                connected: false,
                label: None,
            })
            .as_ref()
        );
        assert!(actions.is_empty());
    }

    #[test]
    fn setsockopt_v6only_other_socket() {
        // Another socket reusing the descriptor number of a tracked one
        let handler = SetsockoptHandler {
            fd: 0,
            level: 1,
            optname: 2,
            optval: 3,
        };
        let mut state = program_state();
        let info = || SocketInfo {
            socket_type: SocketType::Stream,
            af: SocketAfInfo::Ipv6 { v6only: None },
            connected: false,
            label: Some(b"TCPv6".to_vec()),
        };
        state.proc_fd.add_sock_info(1000, 3, info());

        let mut sc = make_setsockopt(3, "SOL_IPV6", "IPV6_V6ONLY", 1);
        sc.args[0] = fd_expr(3, "UNIX:[9]");
        let mut actions = vec![];
        handler.handle(&sc, &mut actions, &mut state).unwrap();
        assert_eq!(state.proc_fd.get_sock_info(1000, 3), Some(&info()));
        assert!(actions.is_empty());
    }

    // Helper to create an AF_INET6 socket syscall
    fn make_socket_inet6(pid: pid_t, sock_type: &str, ret_fd: i64) -> Syscall {
        let mut sc = make_syscall(
            "socket",
            vec![
                named_symbol("AF_INET6"),
                binary_or_flags(&[sock_type, "SOCK_CLOEXEC"]),
            ],
            ret_fd,
        );
        sc.pid = pid;
        sc
    }

    // Helper to create an AF_INET6 socket address
    fn inet6_sockaddr(port: i64, addr: &str) -> Expression {
        Expression::Struct(HashMap::from([
            ("sa_family".to_owned(), named_symbol("AF_INET6")),
            ("sin6_family".to_owned(), named_symbol("AF_INET6")),
            (
                "sin6_port".to_owned(),
                Expression::Integer(IntegerExpression {
                    value: IntegerExpressionValue::Macro {
                        name: "htons".to_owned(),
                        args: vec![int_literal(port)],
                    },
                    metadata: None,
                }),
            ),
            (
                "sin6_addr".to_owned(),
                Expression::Integer(IntegerExpression {
                    value: IntegerExpressionValue::Macro {
                        name: "inet_pton".to_owned(),
                        args: vec![named_symbol("AF_INET6"), buf_expr(addr.as_bytes())],
                    },
                    metadata: None,
                }),
            ),
        ]))
    }

    // Helper to create an AF_INET6 bind syscall with an IPv6 address
    fn make_bind_inet6(pid: pid_t, fd: i64, port: i64, addr: &str) -> Syscall {
        let mut sc = make_syscall("bind", vec![int_literal(fd), inet6_sockaddr(port, addr)], 0);
        sc.pid = pid;
        sc
    }

    // Helper to create an AF_INET6 connect syscall with an IPv6 address
    fn make_connect_inet6(pid: pid_t, fd: i64, addr: &str) -> Syscall {
        let mut sc = make_syscall(
            "connect",
            vec![int_literal(fd), inet6_sockaddr(443, addr)],
            0,
        );
        sc.pid = pid;
        sc
    }

    // Helper to summarize calls opening a socket first, returning the actions following its creation
    fn summarize_after_socket_creation(
        calls: impl IntoIterator<Item = Syscall>,
        bindv6only_default: bool,
    ) -> Vec<ProgramAction> {
        let syscalls = calls
            .into_iter()
            .map(|sc| Ok(SyscallItem::Complete(Box::new(sc))));
        let actions = summarize(syscalls, ProgramState::new("/", bindv6only_default)).unwrap();
        actions[1..actions.len() - 1].to_vec()
    }

    #[test]
    fn dual_stack_bind_unspecified() {
        let actions = summarize_after_socket_creation(
            [
                make_socket_inet6(1000, "SOCK_STREAM", 3),
                make_bind_inet6(1000, 3, 80, "::"),
            ],
            false,
        );

        // Should emit IPv4 action with 0.0.0.0, then IPv6 action with ::
        assert_eq!(
            actions,
            vec![
                ProgramAction::NetworkActivity(
                    NetworkActivity {
                        af: SocketFamily::Ipv4,
                        socket_type: SocketType::Stream,
                        kind: NetworkActivityKind::Bind,
                        local_port: Some(LocalPort::Fixed(NonZeroU16::new(80).unwrap())),
                        address: ActivityAddress::Ip("0.0.0.0".parse::<IpAddr>().unwrap()),
                    }
                    .into()
                ),
                ProgramAction::NetworkActivity(
                    NetworkActivity {
                        af: SocketFamily::Ipv6,
                        socket_type: SocketType::Stream,
                        kind: NetworkActivityKind::Bind,
                        local_port: Some(LocalPort::Fixed(NonZeroU16::new(80).unwrap())),
                        address: ActivityAddress::Ip("::".parse::<IpAddr>().unwrap()),
                    }
                    .into()
                ),
            ]
        );
    }

    #[test]
    fn dual_stack_connect_v4mapped() {
        let actions = summarize_after_socket_creation(
            [
                make_socket_inet6(1000, "SOCK_STREAM", 3),
                make_connect_inet6(1000, 3, "::ffff:192.168.1.1"),
            ],
            false,
        );

        // Should emit IPv4 action with 192.168.1.1, then IPv6 action
        assert_eq!(
            actions,
            vec![
                ProgramAction::NetworkActivity(
                    NetworkActivity {
                        af: SocketFamily::Ipv4,
                        socket_type: SocketType::Stream,
                        kind: NetworkActivityKind::Connect,
                        local_port: None,
                        address: ActivityAddress::Ip("192.168.1.1".parse::<IpAddr>().unwrap()),
                    }
                    .into()
                ),
                ProgramAction::NetworkActivity(
                    NetworkActivity {
                        af: SocketFamily::Ipv6,
                        socket_type: SocketType::Stream,
                        kind: NetworkActivityKind::Connect,
                        local_port: None,
                        address: ActivityAddress::Ip(
                            "::ffff:192.168.1.1".parse::<IpAddr>().unwrap()
                        ),
                    }
                    .into()
                ),
            ]
        );
    }

    #[test]
    fn v6only_bind_no_ipv4() {
        let actions = summarize_after_socket_creation(
            [
                make_socket_inet6(1000, "SOCK_STREAM", 3),
                make_setsockopt(3, "SOL_IPV6", "IPV6_V6ONLY", 1),
                make_bind_inet6(1000, 3, 80, "::"),
            ],
            false,
        );

        // Should only emit IPv6 action, no IPv4
        assert_eq!(
            actions,
            vec![ProgramAction::NetworkActivity(
                NetworkActivity {
                    af: SocketFamily::Ipv6,
                    socket_type: SocketType::Stream,
                    kind: NetworkActivityKind::Bind,
                    local_port: Some(LocalPort::Fixed(NonZeroU16::new(80).unwrap())),
                    address: ActivityAddress::Ip("::".parse::<IpAddr>().unwrap()),
                }
                .into()
            )]
        );
    }

    #[test]
    fn dual_stack_pure_ipv6_no_ipv4() {
        let actions = summarize_after_socket_creation(
            [
                make_socket_inet6(1000, "SOCK_STREAM", 3),
                make_connect_inet6(1000, 3, "2001:db8::1"),
            ],
            false,
        );

        // Pure IPv6 address has no IPv4 equivalent — only IPv6 action emitted
        assert_eq!(
            actions,
            vec![ProgramAction::NetworkActivity(
                NetworkActivity {
                    af: SocketFamily::Ipv6,
                    socket_type: SocketType::Stream,
                    kind: NetworkActivityKind::Connect,
                    local_port: None,
                    address: ActivityAddress::Ip("2001:db8::1".parse::<IpAddr>().unwrap()),
                }
                .into()
            )]
        );
    }

    #[test]
    fn dual_stack_loopback_no_ipv4() {
        let actions = summarize_after_socket_creation(
            [
                make_socket_inet6(1000, "SOCK_STREAM", 3),
                make_bind_inet6(1000, 3, 80, "::1"),
            ],
            false,
        );

        // ::1 is IPv6-only loopback — no IPv4 action
        assert_eq!(
            actions,
            vec![ProgramAction::NetworkActivity(
                NetworkActivity {
                    af: SocketFamily::Ipv6,
                    socket_type: SocketType::Stream,
                    kind: NetworkActivityKind::Bind,
                    local_port: Some(LocalPort::Fixed(NonZeroU16::new(80).unwrap())),
                    address: ActivityAddress::Ip("::1".parse::<IpAddr>().unwrap()),
                }
                .into()
            )]
        );
    }

    // 2. When bindv6only_default is true, IPv6 socket with v6only=None should not emit IPv4
    #[test]
    fn bindv6only_default_true_no_ipv4() {
        let actions = summarize_after_socket_creation(
            [
                make_socket_inet6(1000, "SOCK_STREAM", 3),
                make_bind_inet6(1000, 3, 80, "::"),
            ],
            true,
        );

        // With bindv6only_default=true and v6only=None, should be treated as v6-only
        assert_eq!(
            actions,
            vec![ProgramAction::NetworkActivity(
                NetworkActivity {
                    af: SocketFamily::Ipv6,
                    socket_type: SocketType::Stream,
                    kind: NetworkActivityKind::Bind,
                    local_port: Some(LocalPort::Fixed(NonZeroU16::new(80).unwrap())),
                    address: ActivityAddress::Ip("::".parse::<IpAddr>().unwrap()),
                }
                .into()
            )]
        );
    }

    // Helper to create an AF_INET6 sendto syscall
    fn make_sendto_inet6(pid: pid_t, fd: i64, addr: &str) -> Syscall {
        let mut sc = make_syscall(
            "sendto",
            vec![
                int_literal(fd),
                buf_expr(b"data"),
                int_literal(4),
                int_literal(0),
                inet6_sockaddr(53, addr),
            ],
            4,
        );
        sc.pid = pid;
        sc
    }

    // 3. Dual-stack with sendto emits both IPv4 and IPv6 actions
    #[test]
    fn dual_stack_sendto() {
        let actions = summarize_after_socket_creation(
            [
                make_socket_inet6(1000, "SOCK_DGRAM", 3),
                make_sendto_inet6(1000, 3, "::ffff:8.8.8.8"),
            ],
            false,
        );

        // Should emit IPv4 action with 8.8.8.8, then IPv6 action
        assert_eq!(
            actions,
            vec![
                ProgramAction::NetworkActivity(
                    NetworkActivity {
                        af: SocketFamily::Ipv4,
                        socket_type: SocketType::Datagram,
                        kind: NetworkActivityKind::SendRecv,
                        local_port: None,
                        address: ActivityAddress::Ip("8.8.8.8".parse::<IpAddr>().unwrap()),
                    }
                    .into()
                ),
                ProgramAction::NetworkActivity(
                    NetworkActivity {
                        af: SocketFamily::Ipv6,
                        socket_type: SocketType::Datagram,
                        kind: NetworkActivityKind::SendRecv,
                        local_port: None,
                        address: ActivityAddress::Ip("::ffff:8.8.8.8".parse::<IpAddr>().unwrap()),
                    }
                    .into()
                ),
            ]
        );
    }

    // 4. AF_INET socket never triggers dual-stack path
    #[test]
    fn ipv4_socket_no_dual_stack() {
        let actions = summarize_after_socket_creation(
            [
                make_socket_inet(1000, "SOCK_STREAM", 3),
                make_bind_inet(1000, 3, 80),
            ],
            false,
        );

        // Only one bind action with IPv4, no dual-stack IPv6
        assert_eq!(actions, vec![bind_inet_action(SocketType::Stream, 80)]);
    }
}
