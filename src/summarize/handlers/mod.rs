//! Syscall handlers, producing summary

use std::{
    any::{type_name, type_name_of_val},
    collections::HashMap,
    ffi::OsStr,
    fs::FileType,
    os::{fd::RawFd, unix::ffi::OsStrExt as _},
    path::{Path, PathBuf},
};

use nix::libc::pid_t;

use super::{ProgramState, action::ProgramAction};
use crate::strace::{
    BufferExpression, BufferType, Expression, IntegerExpression, IntegerExpressionValue, Syscall,
};

#[derive(thiserror::Error, Debug)]
pub(crate) enum HandlerError {
    #[error("Unexpected argument type: {arg:?}")]
    ExpressionTypeMismatch { arg: Expression },
    #[error("Missing member {member:?} in struct {struct_:?}")]
    MissingStructMember {
        member: &'static str,
        struct_: HashMap<String, Expression>,
    },
    #[error("Missing argument at index {index}")]
    SyscalllArgIndexOutOfBounds { index: usize },
    #[error("Failed to interpret value {src:?} ({type_src}) as {type_dst}")]
    ValueInterpretationFailed {
        src: String,
        type_src: &'static str,
        type_dst: &'static str,
    },
}

macro_rules! err_expr_type {
    ($arg:expr $(,)?) => {
        HandlerError::ExpressionTypeMismatch {
            arg: ($arg).to_owned(),
        }
    };
}

macro_rules! err_value {
    ($src:expr, $type_src:ty => $type_dst:ty $(,)?) => {
        HandlerError::ValueInterpretationFailed {
            src: format!("{:?}", $src),
            type_src: type_name::<$type_src>(),
            type_dst: type_name::<$type_dst>(),
        }
    };
    ($src:expr, $type_dst:ty $(,)?) => {
        HandlerError::ValueInterpretationFailed {
            src: format!("{:?}", $src),
            type_src: type_name_of_val(&($src)),
            type_dst: type_name::<$type_dst>(),
        }
    };
}

macro_rules! unpack_expr {
    ($expr:expr, $pat:pat => $result:expr $(,)?) => {
        match $expr {
            $pat => $result,
            other => return Err(err_expr_type!(other)),
        }
    };
}

macro_rules! unpack_struct_member {
    ($members:expr, $member:literal $(,)?) => {
        $members
            .get($member)
            .ok_or_else(|| HandlerError::MissingStructMember {
                member: $member,
                struct_: $members.to_owned(),
            })?
    };
}

// Declared after the macros, which are only in scope below their definition
mod dir_entry;
mod fd_fs;
mod memory;
mod open;
mod path;
mod process;
mod sockaddr;
mod socket;
mod timer;
mod walk;

pub(crate) use dir_entry::{LinkHandler, RemoveHandler, RenameHandler};
pub(crate) use fd_fs::{FdSetAttributesHandler, IoctlHandler, StatFdHandler};
pub(crate) use memory::{HugePageHandler, MmapHandler, ShmAtHandler, ShmCtlHandler};
pub(crate) use open::{MknodHandler, OpenHandler};
pub(crate) use path::{
    AccessHandler, FanotifyMarkHandler, FollowSymlink, FsconfigHandler, MountAttrHandler,
    MountHandler, MoveMountHandler, PathHandler, QuotactlHandler,
};
pub(crate) use process::{
    ChdirHandler, ExecHandler, KillHandler, PidfdSendSignalHandler, PivotRootHandler,
    SetSchedulerHandler, SetnsHandler, SpawnHandler, UnshareHandler,
};
pub(crate) use sockaddr::{NetworkHandler, SockaddrArg};
pub(crate) use socket::{DupHandler, DupQualifier, SetsockoptHandler, SocketHandler};
pub(crate) use timer::{EpollCtlHandler, TimerHandler};
pub(crate) use walk::{PathWalk, traverse_path_within};

/// Trait for handling a syscall and producing summary actions
pub(crate) trait SyscallHandler: Send + Sync {
    /// Handle a syscall and append resulting actions
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError>;
}

/// Trait for extracting a syscall argument from an index
trait ExtractArg {
    type Output<'a>;

    fn extract<'a>(&self, sc: &'a Syscall) -> Result<Self::Output<'a>, HandlerError>;
}

impl ExtractArg for usize {
    type Output<'a> = &'a Expression;

    fn extract<'a>(&self, sc: &'a Syscall) -> Result<&'a Expression, HandlerError> {
        sc.args
            .get(*self)
            .ok_or(HandlerError::SyscalllArgIndexOutOfBounds { index: *self })
    }
}

impl ExtractArg for Option<usize> {
    type Output<'a> = Option<&'a Expression>;

    fn extract<'a>(&self, sc: &'a Syscall) -> Result<Option<&'a Expression>, HandlerError> {
        self.map(|i| i.extract(sc)).transpose()
    }
}

/// Get the number of a descriptor argument
fn fd_number(fd: &Expression) -> Result<RawFd, HandlerError> {
    let fd = unpack_expr!(fd, Expression::Integer(fd) => fd);
    let value = fd.value().ok_or_else(|| err_value!(fd, RawFd))?;
    RawFd::try_from(value).map_err(|_| err_value!(value, i64 => RawFd))
}

/// Get the process a pidfd argument designates, if the tracer sees it
fn pidfd_pid(pidfd: &Expression) -> Result<Option<pid_t>, HandlerError> {
    // strace shows the path of a pidfd whose process is outside its PID namespace
    let Some(pid) = pidfd.metadata().and_then(|m| m.strip_prefix(b"pid:")) else {
        return Ok(None);
    };
    str::from_utf8(pid)
        .ok()
        .and_then(|pid| pid.parse().ok())
        .map(Some)
        .ok_or_else(|| err_value!(pid, pid_t))
}

/// Get the path of a path argument
fn path_arg(path: &Expression) -> Result<&Path, HandlerError> {
    Ok(unpack_expr!(
        path,
        Expression::Buffer(BufferExpression {
            value: b,
            type_: BufferType::Unknown,
            truncated: false,
        }) => Path::new(OsStr::from_bytes(b))
    ))
}

/// Get the value of an integer argument
fn integer_arg(arg: &Expression) -> Result<&IntegerExpressionValue, HandlerError> {
    Ok(unpack_expr!(
        arg,
        Expression::Integer(IntegerExpression { value, .. }) => value
    ))
}

/// Classify write access by file type, defaulting to `Write` when the type is unknown
fn write_action(path: PathBuf, file_type: Option<FileType>) -> ProgramAction {
    if file_type.is_some_and(|t| !(t.is_file() || t.is_dir() || t.is_symlink())) {
        ProgramAction::WriteSpecial(path)
    } else {
        ProgramAction::Write(path)
    }
}

/// Classify write access to a path by the type of the file it names
pub(super) fn write_path_action(path: PathBuf) -> ProgramAction {
    let file_type = path.metadata().ok().map(|m| m.file_type());
    write_action(path, file_type)
}

/// Get the label of descriptor metadata, its part before any bracketed details
fn fd_label(metadata: &[u8]) -> &[u8] {
    metadata
        .windows(2)
        .position(|w| w == b":[")
        .map_or(metadata, |i| metadata.split_at(i).0)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{net::Ipv4Addr, num::NonZeroU16};

    use nix::libc::pid_t;

    use super::*;
    use crate::{
        strace::{IntegerExpression, IntegerExpressionValue, NamedSymbol, TraceItem},
        summarize::{
            ActivityAddress, LocalPort, NetworkActivity, NetworkActivityKind, ProgramState,
            SocketFamily, SocketType, program_state, summarize, syscall_map::SYSCALL_MAP,
        },
    };

    // Helper to create a basic Syscall
    pub(crate) fn make_syscall(name: &str, args: Vec<Expression>, ret_val: i64) -> Syscall {
        Syscall {
            pid: 1000,
            rel_ts: 0.0,
            name: name.into(),
            args,
            ret_val: Some(IntegerExpression {
                value: IntegerExpressionValue::Literal(ret_val),
                metadata: None,
            }),
        }
    }

    pub(crate) fn make_failed_syscall(name: &str, args: Vec<Expression>, errno: &str) -> Syscall {
        let mut sc = make_syscall(name, args, -1);
        sc.ret_val.as_mut().unwrap().metadata =
            Some(format!("{errno} (Error message)").into_bytes());
        sc
    }

    // Helper to create a buffer expression
    pub(crate) fn buf_expr(content: &[u8]) -> Expression {
        Expression::Buffer(BufferExpression {
            value: content.to_vec(),
            type_: BufferType::Unknown,
            truncated: false,
        })
    }

    // Helper to create an integer expression from a literal
    pub(crate) fn int_literal(val: i64) -> Expression {
        Expression::Integer(IntegerExpression {
            value: IntegerExpressionValue::Literal(val),
            metadata: None,
        })
    }

    // Helper to create a macro integer expression
    pub(crate) fn macro_expr(name: &str, args: Vec<Expression>) -> Expression {
        Expression::Integer(IntegerExpression {
            value: IntegerExpressionValue::Macro {
                name: name.to_owned(),
                args,
            },
            metadata: None,
        })
    }

    // Helper to create a descriptor expression with metadata
    pub(crate) fn fd_expr(fd: i64, metadata: impl AsRef<OsStr>) -> Expression {
        Expression::Integer(IntegerExpression {
            value: IntegerExpressionValue::Literal(fd),
            metadata: Some(metadata.as_ref().as_bytes().to_vec()),
        })
    }

    // Helper to create an `AT_FDCWD` expression with the working directory as metadata
    pub(crate) fn at_fdcwd_expr(cwd: impl AsRef<OsStr>) -> Expression {
        Expression::Integer(IntegerExpression {
            value: IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(
                "AT_FDCWD".to_owned(),
            )),
            metadata: Some(cwd.as_ref().as_bytes().to_vec()),
        })
    }

    // Helper to create a named symbol integer expression
    pub(crate) fn named_symbol(name: &str) -> Expression {
        Expression::Integer(IntegerExpression {
            value: IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(name.to_owned())),
            metadata: None,
        })
    }

    // Helper to create a BinaryOr flag expression
    pub(crate) fn binary_or_flags(flags: &[&str]) -> Expression {
        Expression::Integer(IntegerExpression {
            value: IntegerExpressionValue::BinaryOr(
                flags
                    .iter()
                    .map(|f| {
                        IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(f.to_string()))
                    })
                    .collect(),
            ),
            metadata: None,
        })
    }

    // Helper to create an AF_INET bind syscall for a given pid, fd, and port
    pub(crate) fn make_bind_inet(pid: pid_t, fd: i64, port: i64) -> Syscall {
        let mut sc = make_syscall(
            "bind",
            vec![
                int_literal(fd),
                Expression::Struct(HashMap::from([
                    ("sa_family".to_owned(), named_symbol("AF_INET")),
                    ("sin_family".to_owned(), named_symbol("AF_INET")),
                    (
                        "sin_port".to_owned(),
                        macro_expr("htons", vec![int_literal(port)]),
                    ),
                    (
                        "sin_addr".to_owned(),
                        macro_expr("inet_addr", vec![buf_expr(b"0.0.0.0")]),
                    ),
                ])),
            ],
            0,
        );
        sc.pid = pid;
        sc
    }

    // Helper to create the action of a make_bind_inet call on a socket of a given type
    pub(crate) fn bind_inet_action(socket_type: SocketType, port: u16) -> ProgramAction {
        ProgramAction::NetworkActivity(
            NetworkActivity {
                af: SocketFamily::Ipv4,
                socket_type,
                kind: NetworkActivityKind::Bind,
                local_port: Some(LocalPort::Fixed(NonZeroU16::new(port).unwrap())),
                address: ActivityAddress::Ip(Ipv4Addr::UNSPECIFIED.into()),
            }
            .into(),
        )
    }

    // Helper to create a socket syscall for a given pid, returning ret_fd
    pub(crate) fn make_socket_inet(pid: pid_t, sock_type: &str, ret_fd: i64) -> Syscall {
        let mut sc = make_syscall(
            "socket",
            vec![
                named_symbol("AF_INET"),
                binary_or_flags(&[sock_type, "SOCK_CLOEXEC"]),
            ],
            ret_fd,
        );
        sc.pid = pid;
        sc
    }

    pub(crate) fn syscall(name: &str, args: Vec<Expression>) -> TraceItem {
        TraceItem::Complete(Box::new(make_syscall(name, args, 0)))
    }

    pub(crate) fn summarize_syscall(sc: Syscall) -> Vec<ProgramAction> {
        let item = TraceItem::Complete(Box::new(sc));
        summarize([Ok(item)], program_state()).unwrap()
    }

    /// Summarize calls into their actions, without the syscall names
    pub(crate) fn actions(syscalls: impl IntoIterator<Item = Syscall>) -> Vec<ProgramAction> {
        item_actions(syscalls.into_iter().map(call_item))
    }

    /// Summarize calls and process events into their actions, without the syscall names
    pub(crate) fn item_actions(items: impl IntoIterator<Item = TraceItem>) -> Vec<ProgramAction> {
        let mut actions = summarize(items.into_iter().map(Ok), program_state()).unwrap();
        actions.retain(|a| !matches!(a, ProgramAction::Syscalls(_)));
        actions
    }

    /// Wrap a fully parsed call as a parser item
    pub(crate) fn call_item(sc: Syscall) -> TraceItem {
        TraceItem::Complete(Box::new(sc))
    }

    /// Summarize a call with its registered handler, without holding it
    pub(crate) fn dispatch(
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) {
        SYSCALL_MAP[sc.name.as_str()]
            .handle(sc, actions, state)
            .unwrap();
    }

    #[test]
    fn extract_arg_missing_usize() {
        let sc = make_syscall("test", vec![], 0);
        let idx: usize = 0;
        let result: Result<&Expression, _> = idx.extract(&sc);
        assert!(matches!(
            result,
            Err(HandlerError::SyscalllArgIndexOutOfBounds { .. })
        ));
    }

    #[test]
    fn extract_arg_option_usize_none() {
        let sc = make_syscall("test", vec![int_literal(42)], 0);
        let idx: Option<usize> = None;
        let result: Result<Option<&Expression>, _> = idx.extract(&sc);
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn extract_arg_option_usize_some() {
        let sc = make_syscall("test", vec![int_literal(42)], 0);
        let idx: Option<usize> = Some(0);
        let result: Result<Option<&Expression>, _> = idx.extract(&sc);
        assert!(result.is_ok());
        assert!(result.unwrap().is_some());
    }
}
