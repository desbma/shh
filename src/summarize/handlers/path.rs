//! Path syscall handlers

use std::{
    ffi::OsString,
    iter,
    os::unix::ffi::{OsStrExt as _, OsStringExt as _},
    path::{Path, PathBuf},
};

use itertools::Itertools as _;
use nix::libc::pid_t;

use super::{
    ExtractArg as _, HandlerError, SyscallHandler, integer_arg, path_arg,
    walk::{resolve_path, traverse_path},
    write_action,
};
use crate::{
    strace::{
        BufferExpression, BufferType, Expression, IntegerExpression, IntegerExpressionValue,
        Syscall,
    },
    summarize::{ProgramState, action::ProgramAction},
};

/// Whether a path syscall acts on the target of the path's last component when it is a symlink
#[expect(clippy::arbitrary_source_item_ordering)]
pub(crate) enum FollowSymlink {
    Always,
    /// When the follow flag is set in the flags argument, or the path ends with a slash
    IfFollowFlag(
        /// Index of the flags argument
        usize,
        &'static str,
    ),
    /// Only when the path ends with a slash
    OnTrailingSlash,
    /// Unless the no-follow flag is set in the flags argument, and the path does not end with a slash
    UnlessNoFollowFlag(
        /// Index of the flags argument
        usize,
        &'static str,
    ),
    Never,
}

/// Handler for syscalls acting on a path possibly relative to a file descriptor
pub(crate) struct PathHandler {
    pub relfd: Option<usize>,
    pub path: usize,
    pub follow: FollowSymlink,
    pub action: fn(PathBuf) -> ProgramAction,
}

impl PathHandler {
    /// Build a handler for a path argument without a directory descriptor, following symlinks
    pub(crate) const fn following(path: usize, action: fn(PathBuf) -> ProgramAction) -> Self {
        Self {
            relfd: None,
            path,
            follow: FollowSymlink::Always,
            action,
        }
    }

    /// Build a handler for a directory descriptor first argument and a path second argument
    pub(crate) const fn at(follow: FollowSymlink, action: fn(PathBuf) -> ProgramAction) -> Self {
        Self {
            relfd: Some(0),
            path: 1,
            follow,
            action,
        }
    }

    /// Build a handler for a path first argument without a directory descriptor, following a symlink only through
    /// a trailing slash
    pub(crate) const fn on_trailing_slash(action: fn(PathBuf) -> ProgramAction) -> Self {
        Self {
            relfd: None,
            path: 0,
            follow: FollowSymlink::OnTrailingSlash,
            action,
        }
    }

    /// Push the actions the syscall takes on its path, and return that path
    pub(super) fn handle_path(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &ProgramState,
    ) -> Result<Option<PathBuf>, HandlerError> {
        let relfd = self.relfd.extract(sc)?;
        let path = self.path.extract(sc)?;

        // A NULL path designates the relative file descriptor itself, like an empty one
        let path = if path.is_null() {
            // Without a descriptor, or with one of unknown path, there is no path to record
            if relfd.and_then(Expression::metadata).is_none() {
                return Ok(None);
            }
            Path::new("")
        } else {
            path_arg(path)?
        };
        let path_bytes = path.as_os_str().as_bytes();
        let trailing_slash = path_bytes.ends_with(b"/");
        let follow = match self.follow {
            FollowSymlink::Always => true,
            FollowSymlink::OnTrailingSlash => trailing_slash,
            FollowSymlink::UnlessNoFollowFlag(flags, no_follow_flag) => {
                trailing_slash || !integer_arg(flags.extract(sc)?)?.is_flag_set(no_follow_flag)
            }
            FollowSymlink::IfFollowFlag(flags, follow_flag) => {
                trailing_slash || integer_arg(flags.extract(sc)?)?.is_flag_set(follow_flag)
            }
            FollowSymlink::Never => false,
        };
        // A trailing `.` component makes the kernel follow the component before it
        let follow = follow || path_bytes.ends_with(b"/.");
        // A descriptor path is already resolved, and may designate a symlink itself
        let traverse = !path_bytes.is_empty();

        let dirs = state.dirs.get(sc.pid);
        let Some(mut path) = resolve_path(path, relfd, &dirs) else {
            return Ok(None);
        };
        if traverse {
            traverse_path(&mut path, state, sc.pid, follow, actions);
        }
        if matches!(self.follow, FollowSymlink::Never) && !sc.is_successful() {
            // A call failing on an absent entry does not act on it
            if sc.errno() == Some("ENOENT") {
                return Ok(Some(path));
            }
            // A call failing on an existing entry, like a creation with EEXIST, depends on it, and acts on it in a
            // run where it is absent
            actions.push(ProgramAction::Read(path.clone()));
        }
        actions.push((self.action)(path.clone()));
        Ok(Some(path))
    }
}

impl SyscallHandler for PathHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        self.handle_path(sc, actions, state).map(|_| ())
    }
}

/// Handler for file access check syscalls
pub(crate) struct AccessHandler {
    pub path: PathHandler,
    pub mode: usize,
}

impl SyscallHandler for AccessHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let mode = integer_arg(self.mode.extract(sc)?)?;
        if let Some(path) = self.path.handle_path(sc, actions, state)? {
            let file_type = path.symlink_metadata().ok().map(|m| m.file_type());
            if mode.is_flag_set("W_OK") {
                actions.push(write_action(path.clone(), file_type));
            }
            // Only a regular file can be executed
            if mode.is_flag_set("X_OK") && file_type.is_none_or(|t| t.is_file()) {
                actions.push(ProgramAction::Exec(path));
            }
        }
        Ok(())
    }
}

/// Handler for `fanotify_mark` syscall
pub(crate) struct FanotifyMarkHandler {
    pub path: PathHandler,
    pub flags: usize,
}

impl SyscallHandler for FanotifyMarkHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let flags = integer_arg(self.flags.extract(sc)?)?;
        // A flush removes marks without looking up the path
        if flags.is_flag_set("FAN_MARK_FLUSH") {
            return Ok(());
        }
        // A mount mark watches the copy of the mount in the caller's namespace; older strace versions print
        // FAN_MARK_MNTNS, which is not one, as FAN_MARK_MOUNT|FAN_MARK_FILESYSTEM
        if flags.is_flag_set("FAN_MARK_MOUNT") && !flags.is_flag_set("FAN_MARK_FILESYSTEM") {
            actions.push(ProgramAction::HostMountNamespace);
        }
        self.path.handle(sc, actions, state)
    }
}

/// Handler for `mount_setattr` and `open_tree_attr` syscalls
pub(crate) struct MountAttrHandler {
    pub path: PathHandler,
    pub attr: usize,
}

impl SyscallHandler for MountAttrHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let requests_shared = match self.attr.extract(sc)? {
            Expression::Struct(members) => {
                integer_arg(unpack_struct_member!(members, "propagation"))?.is_flag_set("MS_SHARED")
            }
            attr if attr.is_null() => false,
            other => return Err(err_expr_type!(other)),
        };
        if requests_shared {
            actions.push(ProgramAction::HostMountNamespace);
        }
        self.path.handle(sc, actions, state)
    }
}

/// Handler for `move_mount` syscall
pub(crate) struct MoveMountHandler {
    pub source: PathHandler,
    pub target: PathHandler,
    pub flags: usize,
}

impl SyscallHandler for MoveMountHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        // The target joins the peer group of the source, or becomes a slave of its master
        if integer_arg(self.flags.extract(sc)?)?.is_flag_set("MOVE_MOUNT_SET_GROUP") {
            actions.push(ProgramAction::HostMountNamespace);
        }
        self.source.handle(sc, actions, state)?;
        self.target.handle(sc, actions, state)
    }
}

/// Handler for mount syscall
pub(crate) struct MountHandler {
    pub source: PathHandler,
    pub target: PathHandler,
    pub flags: usize,
    pub data: usize,
}

impl MountHandler {
    /// Push the actions the syscall takes on the existing paths the values of its data may name
    fn handle_data(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &ProgramState,
    ) -> Result<(), HandlerError> {
        let (data, truncated) = match self.data.extract(sc)? {
            data if data.is_null() => return Ok(()),
            Expression::Buffer(BufferExpression {
                value,
                type_: BufferType::Unknown,
                truncated,
            }) => (value, *truncated),
            other => return Err(err_expr_type!(other)),
        };
        if truncated {
            log::warn!(
                "Data of the mount on {target:?} is cut in the trace after {len} bytes, paths it names past the cut are not recorded",
                target = path_arg(self.target.path.extract(sc)?)?,
                len = data.len()
            );
        }
        // Options are separated by commas, and those taking a value hold it after an `=`; depending on the filesystem
        // and the option, a value names paths to look up or not: an existing path counts as looked up
        split_unescaped(data, b',')
            .filter_map(|option| option.splitn(2, |&b| b == b'=').nth(1))
            .flat_map(option_value_paths)
            .for_each(|path| read_existing_mount_path(&path, state, sc.pid, actions));
        Ok(())
    }
}

impl SyscallHandler for MountHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let mount_flags = integer_arg(self.flags.extract(sc)?)?;
        if mount_flags.is_flag_set("MS_SHARED") {
            actions.push(ProgramAction::HostMountNamespace);
        }
        self.target.handle(sc, actions, state)?;
        // Precedence is remount, bind, propagation change, move, then new mount
        let bind = mount_flags.is_flag_set("MS_BIND");
        if mount_flags.is_flag_set("MS_REMOUNT") {
            // A remount parses its data, unless it only changes the flags of a bind mount
            return if bind {
                Ok(())
            } else {
                self.handle_data(sc, actions, state)
            };
        }
        let propagation =
            mount_flags.is_any_flag_set(&["MS_SHARED", "MS_PRIVATE", "MS_SLAVE", "MS_UNBINDABLE"]);
        if propagation && !bind {
            return Ok(());
        }
        if bind || mount_flags.is_flag_set("MS_MOVE") {
            return self.source.handle(sc, actions, state);
        }
        // Depending on its filesystem type, a new mount looks its source up or takes it as a label: an existing path
        // counts as looked up
        let source = self.source.path.extract(sc)?;
        if !source.is_null() {
            read_existing_mount_path(path_arg(source)?, state, sc.pid, actions);
        }
        self.handle_data(sc, actions, state)
    }
}

/// Handler for `fsconfig` syscall
pub(crate) struct FsconfigHandler {
    pub cmd: usize,
    /// Value of a parameter, relative to the auxiliary descriptor for a path
    pub value: PathHandler,
}

impl SyscallHandler for FsconfigHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let cmd = integer_arg(self.cmd.extract(sc)?)?;
        if cmd.is_flag_set("FSCONFIG_SET_STRING") {
            // Depending on the filesystem and the key, a string value names paths to look up or not: an existing path
            // counts as looked up
            let value = path_arg(self.value.path.extract(sc)?)?;
            option_value_paths(value.as_os_str().as_bytes())
                .for_each(|path| read_existing_mount_path(&path, state, sc.pid, actions));
        } else if cmd.is_any_flag_set(&["FSCONFIG_SET_PATH", "FSCONFIG_SET_PATH_EMPTY"]) {
            self.value.handle(sc, actions, state)?;
        }
        Ok(())
    }
}

/// Handler for `quotactl` syscall
pub(crate) struct QuotactlHandler {
    pub cmd: usize,
    pub device: PathHandler,
    /// Quota file of the `Q_QUOTAON` command
    pub quota_file: PathHandler,
}

impl SyscallHandler for QuotactlHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let cmd = self.cmd.extract(sc)?;
        // Like `QCMD(Q_QUOTAON, USRQUOTA)`
        let subcmd = unpack_expr!(
            cmd,
            Expression::Integer(IntegerExpression {
                value: IntegerExpressionValue::Macro { args, .. },
                ..
            }) => args.first().ok_or_else(|| err_expr_type!(cmd))?
        );
        let subcmd = integer_arg(subcmd)?;
        if subcmd.is_flag_set("Q_QUOTAON") {
            self.quota_file.handle(sc, actions, state)?;
        }
        self.device.handle(sc, actions, state)
    }
}

/// Split bytes on a separator not escaped by a backslash
fn split_unescaped(bytes: &[u8], separator: u8) -> impl Iterator<Item = &[u8]> {
    let mut escaped = false;
    bytes.split(move |&b| {
        let split = !escaped && b == separator;
        escaped = !escaped && b == b'\\';
        split
    })
}

/// Remove the backslashes escaping bytes
fn unescape(bytes: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.iter().copied();
    iter::from_fn(|| match bytes.next()? {
        b'\\' => bytes.next(),
        b => Some(b),
    })
    .collect()
}

/// Get the paths a mount option value may name: itself, unescaped, and each unescaped part between unescaped colons
fn option_value_paths(value: &[u8]) -> impl Iterator<Item = PathBuf> {
    [value.to_vec(), unescape(value)]
        .into_iter()
        .chain(split_unescaped(value, b':').map(unescape))
        .filter(|bytes| !bytes.is_empty())
        .map(|bytes| PathBuf::from(OsString::from_vec(bytes)))
        .unique()
}

/// Record a mount's possible lookup of a path
fn read_existing_mount_path(
    path: &Path,
    state: &ProgramState,
    caller: pid_t,
    actions: &mut Vec<ProgramAction>,
) {
    let Some(mut resolved) = resolve_path(path, None, &state.dirs.get(caller)) else {
        return;
    };
    let mut walk_actions = Vec::new();
    // An empty path designates the working directory, already resolved
    if !path.as_os_str().is_empty() {
        traverse_path(&mut resolved, state, caller, true, &mut walk_actions);
    }
    if resolved.exists() {
        actions.append(&mut walk_actions);
        actions.push(ProgramAction::Read(resolved));
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        fs::{self, File},
        os::unix,
    };

    use super::*;
    use crate::summarize::{
        handlers::tests::{
            actions, at_fdcwd_expr, binary_or_flags, buf_expr, fd_expr, int_literal, macro_expr,
            make_failed_syscall, make_syscall, named_symbol, summarize_syscall, syscall,
        },
        program_state, summarize,
        syscall_map::SYSCALL_MAP,
    };

    #[test]
    fn mkdir_handler() {
        let sc = make_syscall("mkdir", vec![buf_expr(b"/tmp/newdir")], 0);
        assert_eq!(
            actions([sc]),
            vec![ProgramAction::Create("/tmp/newdir".into())]
        );
    }

    #[test]
    fn mkdirat_handler() {
        let sc = make_syscall("mkdirat", vec![int_literal(3), buf_expr(b"subdir")], 0);
        assert_eq!(actions([sc]), vec![ProgramAction::Create("/subdir".into())]);
    }

    #[test]
    fn mkdir_handler_wrong_path_type() {
        let handler = SYSCALL_MAP["mkdir"];
        let sc = make_syscall("mkdir", vec![int_literal(42)], 0);
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::ExpressionTypeMismatch { .. })
        ));
        assert!(actions.is_empty());
    }

    #[test]
    fn mount_handler_ms_shared() {
        let read_target = ProgramAction::Read("/mnt".into());
        for (flags, expected) in [
            (
                named_symbol("MS_SHARED"),
                vec![ProgramAction::HostMountNamespace, read_target.clone()],
            ),
            (
                binary_or_flags(&["MS_NODEV", "MS_NOEXEC"]),
                vec![read_target],
            ),
        ] {
            let sc = make_syscall(
                "mount",
                vec![
                    named_symbol("NULL"),
                    buf_expr(b"/mnt"),
                    buf_expr(b"tmpfs"),
                    flags,
                    named_symbol("NULL"),
                ],
                0,
            );
            assert_eq!(actions([sc]), expected);
        }
    }

    #[test]
    fn mount_handler_wrong_flags_type() {
        let handler = SYSCALL_MAP["mount"];
        let sc = make_syscall(
            "mount",
            vec![
                buf_expr(b"source"),
                buf_expr(b"/mnt"),
                buf_expr(b"tmpfs"),
                buf_expr(b"invalid"),
            ],
            0,
        );
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::ExpressionTypeMismatch { .. })
        ));
        assert!(actions.is_empty());
    }

    #[test]
    fn mount_attr_handler_undecoded_attr() {
        let handler = SYSCALL_MAP["mount_setattr"];
        // An attribute strace could not read, printed as its address
        let attr = int_literal(0x1234);
        let sc = make_syscall(
            "mount_setattr",
            vec![
                named_symbol("AT_FDCWD"),
                buf_expr(b"/mnt"),
                int_literal(0),
                attr.clone(),
                int_literal(32),
            ],
            0,
        );
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::ExpressionTypeMismatch { arg }) if arg == attr
        ));
        assert!(actions.is_empty());
    }

    #[test]
    fn stat_path_handler() {
        let sc = make_syscall("stat", vec![buf_expr(b"/etc/passwd")], 0);
        assert_eq!(
            actions([sc]),
            vec![ProgramAction::Read("/etc/passwd".into())]
        );
    }

    #[test]
    fn newfstatat_handler() {
        let sc = make_syscall(
            "newfstatat",
            vec![
                int_literal(3),
                buf_expr(b"file"),
                Expression::Struct(HashMap::new()),
                int_literal(0),
            ],
            0,
        );
        assert_eq!(actions([sc]), vec![ProgramAction::Read("/file".into())]);
    }

    #[test]
    fn newfstatat_empty_path_on_pipe() {
        let sc = make_syscall(
            "newfstatat",
            vec![
                fd_expr(3, "pipe:[42]"),
                buf_expr(b""),
                Expression::Struct(HashMap::new()),
                named_symbol("AT_EMPTY_PATH"),
            ],
            0,
        );
        assert!(actions([sc]).is_empty());
    }

    #[test]
    fn stat_path_handler_wrong_type() {
        let handler = SYSCALL_MAP["stat"];
        let sc = make_syscall("stat", vec![int_literal(42)], 0);
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::ExpressionTypeMismatch { .. })
        ));
        assert!(actions.is_empty());
    }

    #[test]
    fn utimensat_null_path_writes_fd_path() {
        let _ = simple_logger::SimpleLogger::new().init();

        // glibc's futimens(fd, times)
        let fd = fd_expr(3, "/var/lib/test");
        for name in ["utimensat", "utimensat_time64"] {
            let syscalls = [Ok(syscall(
                name,
                vec![
                    fd.clone(),
                    named_symbol("NULL"),
                    named_symbol("NULL"),
                    int_literal(0),
                ],
            ))];
            assert_eq!(
                summarize(syscalls, program_state()).unwrap(),
                vec![
                    ProgramAction::SetAttributes("/var/lib/test".into()),
                    ProgramAction::Syscalls([name.into()].into()),
                ]
            );
        }
    }

    #[test]
    fn write_symlink_follow() {
        let _ = simple_logger::SimpleLogger::new().init();

        let state = program_state();

        let temp_dir = tempfile::tempdir().unwrap();
        let target = temp_dir.path().join("target");
        let link = temp_dir.path().join("link");
        File::create(&target).unwrap();
        unix::fs::symlink(&target, &link).unwrap();
        let target_dir = temp_dir.path().join("target_dir");
        let link_dir = temp_dir.path().join("link_dir");
        fs::create_dir(&target_dir).unwrap();
        unix::fs::symlink(&target_dir, &link_dir).unwrap();
        let link_str = link.to_str().unwrap();
        let syscalls = [
            Ok(syscall(
                "utimensat",
                vec![
                    named_symbol("AT_FDCWD"),
                    buf_expr(link_str.as_bytes()),
                    named_symbol("NULL"),
                    named_symbol("AT_SYMLINK_NOFOLLOW"),
                ],
            )),
            Ok(syscall(
                "chmod",
                vec![buf_expr(link_str.as_bytes()), int_literal(0o644)],
            )),
            Ok(syscall(
                "chown32",
                vec![
                    buf_expr(link_str.as_bytes()),
                    int_literal(0),
                    int_literal(0),
                ],
            )),
            Ok(syscall(
                "truncate64",
                vec![buf_expr(link_str.as_bytes()), int_literal(0)],
            )),
            Ok(syscall("unlink", vec![buf_expr(link_str.as_bytes())])),
            // A trailing slash follows the symlink despite AT_SYMLINK_NOFOLLOW
            Ok(syscall(
                "utimensat",
                vec![
                    named_symbol("AT_FDCWD"),
                    buf_expr(format!("{}/", link_dir.to_str().unwrap()).as_bytes()),
                    named_symbol("NULL"),
                    named_symbol("AT_SYMLINK_NOFOLLOW"),
                ],
            )),
            Ok(syscall(
                "unlink",
                vec![buf_expr(link_dir.join("file").as_os_str().as_bytes())],
            )),
        ];
        assert_eq!(
            summarize(syscalls, state).unwrap(),
            vec![
                ProgramAction::SetAttributes(link.clone()),
                ProgramAction::Read(link.clone()),
                ProgramAction::SetAttributes(target.clone()),
                ProgramAction::Read(link.clone()),
                ProgramAction::SetAttributes(target.clone()),
                ProgramAction::Read(link.clone()),
                ProgramAction::Write(target),
                ProgramAction::Remove(link.clone()),
                ProgramAction::RequireSameMount(link, temp_dir.path().to_owned()),
                ProgramAction::Read(link_dir.clone()),
                ProgramAction::SetAttributes(target_dir.clone()),
                ProgramAction::Read(link_dir),
                ProgramAction::Remove(target_dir.join("file")),
                ProgramAction::RequireSameMount(target_dir.join("file"), target_dir.clone()),
                ProgramAction::Syscalls(
                    [
                        "chmod".into(),
                        "chown32".into(),
                        "truncate64".into(),
                        "unlink".into(),
                        "utimensat".into()
                    ]
                    .into()
                ),
            ]
        );
    }

    #[test]
    fn write_fd_symlink_no_follow() {
        let _ = simple_logger::SimpleLogger::new().init();

        let state = program_state();

        let temp_dir = tempfile::tempdir().unwrap();
        let target = temp_dir.path().join("target");
        let link = temp_dir.path().join("link");
        File::create(&target).unwrap();
        unix::fs::symlink(&target, &link).unwrap();
        // O_PATH|O_NOFOLLOW descriptor of the symlink
        let fd = fd_expr(3, &link);
        let syscalls = [Ok(syscall(
            "fchownat",
            vec![
                fd,
                buf_expr(b""),
                int_literal(0),
                int_literal(0),
                named_symbol("AT_EMPTY_PATH"),
            ],
        ))];
        assert_eq!(
            summarize(syscalls, state).unwrap(),
            vec![
                ProgramAction::SetAttributes(link),
                ProgramAction::Syscalls(["fchownat".into()].into()),
            ]
        );
    }

    #[test]
    fn write_at_symlink_no_follow_flag() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let target = temp_dir.path().join("target");
        let link = temp_dir.path().join("link");
        File::create(&target).unwrap();
        unix::fs::symlink(&target, &link).unwrap();
        let dir_fd = fd_expr(3, temp_dir.path());
        for (flags, path_actions) in [
            (
                named_symbol("AT_SYMLINK_NOFOLLOW"),
                vec![ProgramAction::SetAttributes(link.clone())],
            ),
            (
                int_literal(0),
                vec![
                    ProgramAction::Read(link.clone()),
                    ProgramAction::SetAttributes(target.clone()),
                ],
            ),
        ] {
            for (name, args) in [
                (
                    "fchmodat2",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        int_literal(0o644),
                        flags.clone(),
                    ],
                ),
                (
                    "fchownat",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        int_literal(0),
                        int_literal(0),
                        flags.clone(),
                    ],
                ),
                (
                    "file_setattr",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        Expression::Struct(HashMap::from([(
                            "fa_xflags".to_owned(),
                            int_literal(0),
                        )])),
                        int_literal(24),
                        flags.clone(),
                    ],
                ),
                (
                    "removexattrat",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        flags.clone(),
                        buf_expr(b"user.test"),
                    ],
                ),
                (
                    "setxattrat",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        flags.clone(),
                        buf_expr(b"user.test"),
                        Expression::Struct(HashMap::from([
                            ("value".to_owned(), buf_expr(b"value")),
                            ("size".to_owned(), int_literal(5)),
                            ("flags".to_owned(), int_literal(0)),
                        ])),
                        int_literal(16),
                    ],
                ),
                (
                    "utimensat",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        named_symbol("NULL"),
                        flags.clone(),
                    ],
                ),
            ] {
                assert_eq!(
                    summarize([Ok(syscall(name, args))], program_state()).unwrap(),
                    [
                        path_actions.clone(),
                        vec![ProgramAction::Syscalls([name.into()].into())]
                    ]
                    .concat()
                );
            }
        }
    }

    #[test]
    fn utimensat_null_path_closed_fd() {
        let _ = simple_logger::SimpleLogger::new().init();

        let state = program_state();

        let syscalls = [Ok(syscall(
            "utimensat",
            vec![
                int_literal(3),
                named_symbol("NULL"),
                named_symbol("NULL"),
                int_literal(0),
            ],
        ))];
        assert_eq!(
            summarize(syscalls, state).unwrap(),
            vec![ProgramAction::Syscalls(["utimensat".into()].into())]
        );
    }

    #[test]
    fn create_symlink_no_follow() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let link = temp_dir.path().join("link");
        unix::fs::symlink(temp_dir.path().join("missing"), &link).unwrap();
        let dir_fd = fd_expr(3, temp_dir.path());
        // The entry a successful call creates is a symlink when handled if the call made one, or if one
        // replaced it since
        for (name, args) in [
            (
                "mkdir",
                vec![buf_expr(link.as_os_str().as_bytes()), int_literal(0o755)],
            ),
            (
                "symlink",
                vec![buf_expr(b"/src"), buf_expr(link.as_os_str().as_bytes())],
            ),
            (
                "symlinkat",
                vec![buf_expr(b"/src"), dir_fd.clone(), buf_expr(b"link")],
            ),
            (
                "link",
                vec![buf_expr(b"/src"), buf_expr(link.as_os_str().as_bytes())],
            ),
            (
                "linkat",
                vec![
                    named_symbol("AT_FDCWD"),
                    buf_expr(b"/src"),
                    dir_fd.clone(),
                    buf_expr(b"link"),
                    int_literal(0),
                ],
            ),
            // A trailing slash does not make the kernel follow the entry a call creates
            (
                "mkdirat",
                vec![dir_fd.clone(), buf_expr(b"link/"), int_literal(0o755)],
            ),
        ] {
            // A hard link also reads its source, and needs it on the mount of the new entry's directory
            let hard_link = matches!(name, "link" | "linkat");
            let old = hard_link.then(|| ProgramAction::Read("/src".into()));
            let same_mount = hard_link.then(|| {
                ProgramAction::RequireSameMount("/src".into(), temp_dir.path().to_owned())
            });
            assert_eq!(
                summarize([Ok(syscall(name, args))], program_state()).unwrap(),
                old.into_iter()
                    .chain([ProgramAction::Create(link.clone())])
                    .chain(same_mount)
                    .chain([ProgramAction::Syscalls([name.into()].into())])
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn create_existing_path_reads() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let dir = temp_dir.path().join("dir");
        fs::create_dir(&dir).unwrap();
        let link = temp_dir.path().join("link");
        unix::fs::symlink(temp_dir.path().join("missing"), &link).unwrap();
        for path in [dir, link] {
            // Failing with EEXIST, which `summarize` keeps
            let mkdir = make_failed_syscall(
                "mkdir",
                vec![buf_expr(path.as_os_str().as_bytes()), int_literal(0o755)],
                "EEXIST",
            );
            assert_eq!(
                summarize_syscall(mkdir),
                vec![
                    ProgramAction::Read(path.clone()),
                    ProgramAction::Create(path),
                    ProgramAction::Syscalls(["mkdir".into()].into()),
                ]
            );
        }
    }

    #[test]
    fn create_through_dotdot() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let link_dir = temp_dir.path().join("links");
        let target_dir = temp_dir.path().join("target");
        let inner_dir = target_dir.join("inner");
        fs::create_dir(&link_dir).unwrap();
        fs::create_dir_all(&inner_dir).unwrap();
        fs::create_dir(target_dir.join("x")).unwrap();
        let link = link_dir.join("link");
        unix::fs::symlink(&inner_dir, &link).unwrap();
        let link_dotdot = link_dir.join("dotdot");
        unix::fs::symlink("link/../x", &link_dotdot).unwrap();
        // The directory `..` leaves is read, and when reached through a symlink, `..` leaves its target
        for (path, reads, created) in [
            (
                inner_dir.join("../x/new"),
                vec![inner_dir.clone()],
                target_dir.join("x/new"),
            ),
            (
                link.join("../new"),
                vec![link.clone(), inner_dir.clone()],
                target_dir.join("new"),
            ),
            (
                link_dotdot.join("new"),
                vec![link_dotdot.clone(), link.clone(), inner_dir.clone()],
                target_dir.join("x/new"),
            ),
        ] {
            let args = vec![
                buf_expr(b"/dev/null"),
                buf_expr(path.as_os_str().as_bytes()),
            ];
            assert_eq!(
                summarize([Ok(syscall("symlink", args))], program_state()).unwrap(),
                [
                    reads.into_iter().map(ProgramAction::Read).collect(),
                    vec![
                        ProgramAction::Create(created),
                        ProgramAction::Syscalls(["symlink".into()].into()),
                    ],
                ]
                .concat()
            );
        }
    }

    #[test]
    fn create_through_nested_symlink_target() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let link_dir = temp_dir.path().join("www");
        let cache_dir = temp_dir.path().join("cache");
        fs::create_dir(&link_dir).unwrap();
        fs::create_dir_all(cache_dir.join("subdir")).unwrap();
        let public = link_dir.join("public");
        let bridge = link_dir.join("bridge");
        unix::fs::symlink("bridge/subdir", &public).unwrap();
        unix::fs::symlink(&cache_dir, &bridge).unwrap();
        let args = vec![
            buf_expr(public.join("new").as_os_str().as_bytes()),
            int_literal(0o755),
        ];
        assert_eq!(
            summarize([Ok(syscall("mkdir", args))], program_state()).unwrap(),
            vec![
                ProgramAction::Read(public),
                ProgramAction::Read(bridge),
                ProgramAction::Create(cache_dir.join("subdir/new")),
                ProgramAction::Syscalls(["mkdir".into()].into()),
            ]
        );
    }

    #[test]
    fn lsetxattr_failed_symlink_writes() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let link = temp_dir.path().join("link");
        unix::fs::symlink(temp_dir.path().join("missing"), &link).unwrap();
        // Failing with EEXIST on an existing attribute, after the mount write check
        let lsetxattr = make_failed_syscall(
            "lsetxattr",
            vec![
                buf_expr(link.as_os_str().as_bytes()),
                buf_expr(b"trusted.test"),
                buf_expr(b""),
                int_literal(0),
                named_symbol("XATTR_CREATE"),
            ],
            "EEXIST",
        );
        assert_eq!(
            summarize_syscall(lsetxattr),
            vec![
                ProgramAction::SetAttributes(link),
                ProgramAction::Syscalls(["lsetxattr".into()].into()),
            ]
        );
    }

    #[test]
    fn lchown_trailing_slash_follows() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let target = temp_dir.path().join("target");
        let link = temp_dir.path().join("link");
        fs::create_dir(&target).unwrap();
        unix::fs::symlink(&target, &link).unwrap();
        let link_bytes = link.as_os_str().as_bytes();
        for name in ["lchown", "lchown32"] {
            let lchown =
                |path: &[u8]| syscall(name, vec![buf_expr(path), int_literal(0), int_literal(0)]);
            assert_eq!(
                summarize([Ok(lchown(link_bytes))], program_state()).unwrap(),
                vec![
                    ProgramAction::SetAttributes(link.clone()),
                    ProgramAction::Syscalls([name.into()].into()),
                ]
            );
            for suffix in [&b"/"[..], b"/."] {
                assert_eq!(
                    summarize(
                        [Ok(lchown(&[link_bytes, suffix].concat()))],
                        program_state()
                    )
                    .unwrap(),
                    vec![
                        ProgramAction::Read(link.clone()),
                        ProgramAction::SetAttributes(target.clone()),
                        ProgramAction::Syscalls([name.into()].into()),
                    ]
                );
            }
        }
    }

    #[test]
    fn read_path_follows_symlink() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let target = temp_dir.path().join("target");
        let link = temp_dir.path().join("link");
        File::create(&target).unwrap();
        unix::fs::symlink(&target, &link).unwrap();
        let link_bytes = link.as_os_str().as_bytes();
        let stat_buf = Expression::Struct(HashMap::from([("st_size".to_owned(), int_literal(0))]));
        let statfs_buf = Expression::Struct(HashMap::from([(
            "f_type".to_owned(),
            named_symbol("TMPFS_MAGIC"),
        )]));
        for (name, args) in [
            ("access", vec![buf_expr(link_bytes), named_symbol("R_OK")]),
            (
                "faccessat",
                vec![
                    fd_expr(3, temp_dir.path()),
                    buf_expr(b"link"),
                    named_symbol("R_OK"),
                ],
            ),
            (
                "getxattr",
                vec![
                    buf_expr(link_bytes),
                    buf_expr(b"user.test"),
                    buf_expr(b"value"),
                    int_literal(4096),
                ],
            ),
            (
                "listxattr",
                vec![buf_expr(link_bytes), buf_expr(b""), int_literal(4096)],
            ),
            ("oldstat", vec![buf_expr(link_bytes), stat_buf.clone()]),
            ("stat64", vec![buf_expr(link_bytes), stat_buf.clone()]),
            ("statfs", vec![buf_expr(link_bytes), statfs_buf.clone()]),
            (
                "statfs64",
                vec![buf_expr(link_bytes), int_literal(84), statfs_buf.clone()],
            ),
        ] {
            assert_eq!(
                summarize([Ok(syscall(name, args))], program_state()).unwrap(),
                vec![
                    ProgramAction::Read(link.clone()),
                    ProgramAction::Read(target.clone()),
                    ProgramAction::Syscalls([name.into()].into()),
                ]
            );
        }
    }

    #[test]
    fn read_symlink_no_follow() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let target = temp_dir.path().join("target");
        let link = temp_dir.path().join("link");
        fs::create_dir(&target).unwrap();
        unix::fs::symlink(&target, &link).unwrap();
        let stat_buf = Expression::Struct(HashMap::from([("st_size".to_owned(), int_literal(0))]));
        // A trailing slash follows the link
        for (suffix, path_actions) in [
            (&b""[..], vec![ProgramAction::Read(link.clone())]),
            (
                b"/",
                vec![
                    ProgramAction::Read(link.clone()),
                    ProgramAction::Read(target.clone()),
                ],
            ),
        ] {
            let link_bytes = [link.as_os_str().as_bytes(), suffix].concat();
            for (name, args) in [
                (
                    "lgetxattr",
                    vec![
                        buf_expr(&link_bytes),
                        buf_expr(b"trusted.test"),
                        buf_expr(b"value"),
                        int_literal(4096),
                    ],
                ),
                (
                    "llistxattr",
                    vec![buf_expr(&link_bytes), buf_expr(b""), int_literal(4096)],
                ),
                ("lstat", vec![buf_expr(&link_bytes), stat_buf.clone()]),
                ("lstat64", vec![buf_expr(&link_bytes), stat_buf.clone()]),
                ("oldlstat", vec![buf_expr(&link_bytes), stat_buf.clone()]),
                (
                    "readlink",
                    vec![
                        buf_expr(&link_bytes),
                        buf_expr(b"target"),
                        int_literal(4096),
                    ],
                ),
                (
                    "readlinkat",
                    vec![
                        fd_expr(3, temp_dir.path()),
                        buf_expr(&[&b"link"[..], suffix].concat()),
                        buf_expr(b"target"),
                        int_literal(4096),
                    ],
                ),
            ] {
                // Reading the directory as a symlink fails
                let sc = if suffix.is_empty() || !name.starts_with("readlink") {
                    make_syscall(name, args, 0)
                } else {
                    make_failed_syscall(name, args, "EINVAL")
                };
                assert_eq!(
                    summarize_syscall(sc),
                    [
                        path_actions.clone(),
                        vec![ProgramAction::Syscalls([name.into()].into())]
                    ]
                    .concat()
                );
            }
        }
    }

    #[test]
    fn read_symlink_follow_flags() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let target = temp_dir.path().join("target");
        let link = temp_dir.path().join("link");
        File::create(&target).unwrap();
        unix::fs::symlink(&target, &link).unwrap();
        let dir_fd = fd_expr(3, temp_dir.path());
        let stat_buf = Expression::Struct(HashMap::from([("st_size".to_owned(), int_literal(0))]));
        for (follow, path_actions) in [
            (false, vec![ProgramAction::Read(link.clone())]),
            (
                true,
                vec![
                    ProgramAction::Read(link.clone()),
                    ProgramAction::Read(target.clone()),
                ],
            ),
        ] {
            // Flags with the given flag added when enabled
            let flags_with = |base: &[&str], flag: &str, enabled: bool| {
                let mut flags = base.to_vec();
                flags.extend(enabled.then_some(flag));
                match flags.as_slice() {
                    [] => int_literal(0),
                    [single] => named_symbol(single),
                    _ => binary_or_flags(&flags),
                }
            };
            for (name, args) in [
                (
                    "faccessat2",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        named_symbol("R_OK"),
                        flags_with(&["AT_EACCESS"], "AT_SYMLINK_NOFOLLOW", !follow),
                    ],
                ),
                (
                    "fanotify_mark",
                    vec![
                        fd_expr(4, "anon_inode:[fanotify]"),
                        flags_with(&["FAN_MARK_ADD"], "FAN_MARK_DONT_FOLLOW", !follow),
                        named_symbol("FAN_MODIFY"),
                        dir_fd.clone(),
                        buf_expr(b"link"),
                    ],
                ),
                (
                    "file_getattr",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        Expression::Struct(HashMap::from([(
                            "fa_xflags".to_owned(),
                            int_literal(0),
                        )])),
                        int_literal(24),
                        flags_with(&[], "AT_SYMLINK_NOFOLLOW", !follow),
                    ],
                ),
                (
                    "fspick",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        flags_with(&["FSPICK_CLOEXEC"], "FSPICK_SYMLINK_NOFOLLOW", !follow),
                    ],
                ),
                (
                    "fstatat64",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        stat_buf.clone(),
                        flags_with(&[], "AT_SYMLINK_NOFOLLOW", !follow),
                    ],
                ),
                (
                    "getxattrat",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        flags_with(&[], "AT_SYMLINK_NOFOLLOW", !follow),
                        buf_expr(b"user.test"),
                        Expression::Struct(HashMap::from([
                            ("value".to_owned(), buf_expr(b"value")),
                            ("size".to_owned(), int_literal(4096)),
                            ("flags".to_owned(), int_literal(0)),
                        ])),
                        int_literal(16),
                    ],
                ),
                (
                    "inotify_add_watch",
                    vec![
                        fd_expr(4, "anon_inode:inotify"),
                        buf_expr(link.as_os_str().as_bytes()),
                        flags_with(&["IN_MODIFY"], "IN_DONT_FOLLOW", !follow),
                    ],
                ),
                (
                    "listxattrat",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        flags_with(&[], "AT_SYMLINK_NOFOLLOW", !follow),
                        buf_expr(b""),
                        int_literal(4096),
                    ],
                ),
                (
                    "mount_setattr",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        flags_with(&["AT_RECURSIVE"], "AT_SYMLINK_NOFOLLOW", !follow),
                        Expression::Struct(HashMap::from([
                            ("attr_set".to_owned(), named_symbol("MOUNT_ATTR_RDONLY")),
                            ("attr_clr".to_owned(), int_literal(0)),
                            ("propagation".to_owned(), int_literal(0)),
                            ("userns_fd".to_owned(), int_literal(0)),
                        ])),
                        int_literal(32),
                    ],
                ),
                (
                    "name_to_handle_at",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        Expression::Struct(HashMap::from([(
                            "handle_type".to_owned(),
                            int_literal(1),
                        )])),
                        Expression::Collection {
                            complement: false,
                            values: vec![(None, int_literal(42))],
                            truncated: false,
                        },
                        flags_with(&["AT_HANDLE_FID"], "AT_SYMLINK_FOLLOW", follow),
                    ],
                ),
                (
                    "newfstatat",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        stat_buf.clone(),
                        flags_with(&[], "AT_SYMLINK_NOFOLLOW", !follow),
                    ],
                ),
                (
                    "open_tree",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        flags_with(&["OPEN_TREE_CLOEXEC"], "AT_SYMLINK_NOFOLLOW", !follow),
                    ],
                ),
                (
                    "open_tree_attr",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        flags_with(&["OPEN_TREE_CLONE"], "AT_SYMLINK_NOFOLLOW", !follow),
                        named_symbol("NULL"),
                        int_literal(0),
                    ],
                ),
                (
                    "statx",
                    vec![
                        dir_fd.clone(),
                        buf_expr(b"link"),
                        flags_with(&["AT_STATX_SYNC_AS_STAT"], "AT_SYMLINK_NOFOLLOW", !follow),
                        named_symbol("STATX_ALL"),
                        Expression::Struct(HashMap::from([(
                            "stx_mask".to_owned(),
                            named_symbol("STATX_ALL"),
                        )])),
                    ],
                ),
                (
                    "umount2",
                    vec![
                        buf_expr(link.as_os_str().as_bytes()),
                        flags_with(&["MNT_DETACH"], "UMOUNT_NOFOLLOW", !follow),
                    ],
                ),
            ] {
                assert_eq!(
                    summarize([Ok(syscall(name, args))], program_state()).unwrap(),
                    [
                        path_actions.clone(),
                        vec![ProgramAction::Syscalls([name.into()].into())]
                    ]
                    .concat()
                );
            }
        }
    }

    #[test]
    fn readlink_non_symlink_reads() {
        let _ = simple_logger::SimpleLogger::new().init();

        // Failing with EINVAL on an entry that is not a symlink, which `summarize` keeps
        let sc = make_failed_syscall(
            "readlink",
            vec![
                buf_expr(b"/var/lib/file"),
                named_symbol("NULL"),
                int_literal(4096),
            ],
            "EINVAL",
        );
        assert_eq!(
            summarize_syscall(sc),
            vec![
                ProgramAction::Read("/var/lib/file".into()),
                ProgramAction::Syscalls(["readlink".into()].into()),
            ]
        );
    }

    #[test]
    fn access_check_modes() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let dir = temp_dir.path().to_owned();
        let file = dir.join("file");
        File::create(&file).unwrap();
        let dev_null = PathBuf::from("/dev/null");
        for (path, mode, path_actions) in [
            (
                &file,
                named_symbol("F_OK"),
                vec![ProgramAction::Read(file.clone())],
            ),
            (
                &file,
                named_symbol("W_OK"),
                vec![
                    ProgramAction::Read(file.clone()),
                    ProgramAction::Write(file.clone()),
                ],
            ),
            (
                &file,
                named_symbol("X_OK"),
                vec![
                    ProgramAction::Read(file.clone()),
                    ProgramAction::Exec(file.clone()),
                ],
            ),
            // Execution of a directory checks its search permission only
            (
                &dir,
                binary_or_flags(&["R_OK", "W_OK", "X_OK"]),
                vec![
                    ProgramAction::Read(dir.clone()),
                    ProgramAction::Write(dir.clone()),
                ],
            ),
            // A device can not be executed
            (
                &dev_null,
                binary_or_flags(&["R_OK", "W_OK", "X_OK"]),
                vec![
                    ProgramAction::Read(dev_null.clone()),
                    ProgramAction::WriteSpecial(dev_null.clone()),
                ],
            ),
        ] {
            let path = buf_expr(path.as_os_str().as_bytes());
            for (name, args) in [
                ("access", vec![path.clone(), mode.clone()]),
                (
                    "faccessat",
                    vec![named_symbol("AT_FDCWD"), path.clone(), mode.clone()],
                ),
                (
                    "faccessat2",
                    vec![
                        named_symbol("AT_FDCWD"),
                        path.clone(),
                        mode.clone(),
                        int_literal(0),
                    ],
                ),
            ] {
                assert_eq!(
                    summarize([Ok(syscall(name, args))], program_state()).unwrap(),
                    [
                        path_actions.clone(),
                        vec![ProgramAction::Syscalls([name.into()].into())]
                    ]
                    .concat()
                );
            }
        }

        // The link itself, not its target, when not followed
        let link = dir.join("link");
        unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(
            summarize_syscall(make_syscall(
                "faccessat2",
                vec![
                    named_symbol("AT_FDCWD"),
                    buf_expr(link.as_os_str().as_bytes()),
                    named_symbol("X_OK"),
                    named_symbol("AT_SYMLINK_NOFOLLOW"),
                ],
                0,
            )),
            vec![
                ProgramAction::Read(link),
                ProgramAction::Syscalls(["faccessat2".into()].into()),
            ]
        );
    }

    #[test]
    fn fanotify_mark_flush_ignores_path() {
        let _ = simple_logger::SimpleLogger::new().init();

        // An unreadable path is printed as its address
        for path in [buf_expr(b"/etc"), int_literal(0x1234)] {
            assert_eq!(
                summarize_syscall(make_syscall(
                    "fanotify_mark",
                    vec![
                        fd_expr(3, "anon_inode:[fanotify]"),
                        named_symbol("FAN_MARK_FLUSH"),
                        int_literal(0),
                        named_symbol("AT_FDCWD"),
                        path,
                    ],
                    0,
                )),
                vec![ProgramAction::Syscalls(["fanotify_mark".into()].into())]
            );
        }
    }

    #[test]
    fn fanotify_mark_mount_acts_on_host_mount_namespace() {
        let _ = simple_logger::SimpleLogger::new().init();

        for (flags, mut expected) in [
            (
                &["FAN_MARK_ADD", "FAN_MARK_MOUNT"][..],
                vec![ProgramAction::HostMountNamespace],
            ),
            // FAN_MARK_MNTNS, as printed by strace 6.13
            (
                &["FAN_MARK_ADD", "FAN_MARK_MOUNT", "FAN_MARK_FILESYSTEM"],
                vec![],
            ),
            (&["FAN_MARK_ADD", "FAN_MARK_MNTNS"], vec![]),
        ] {
            expected.extend([
                ProgramAction::Read("/etc".into()),
                ProgramAction::Syscalls(["fanotify_mark".into()].into()),
            ]);
            assert_eq!(
                summarize_syscall(make_syscall(
                    "fanotify_mark",
                    vec![
                        fd_expr(3, "anon_inode:[fanotify]"),
                        binary_or_flags(flags),
                        named_symbol("FAN_MODIFY"),
                        named_symbol("AT_FDCWD"),
                        buf_expr(b"/etc"),
                    ],
                    0,
                )),
                expected
            );
        }
    }

    #[test]
    fn mount_attr_calls_act_on_host_mount_namespace() {
        let read_target = ProgramAction::Read("/mnt".into());
        let shared = Some(named_symbol("MS_SHARED"));
        // A propagation of None stands for a NULL attribute pointer
        for (name, flags, propagation, expect_shared) in [
            ("mount_setattr", None, shared.clone(), true),
            (
                "mount_setattr",
                Some("AT_RECURSIVE"),
                Some(named_symbol("MS_PRIVATE")),
                false,
            ),
            ("mount_setattr", None, Some(int_literal(0)), false),
            ("open_tree_attr", None, shared.clone(), true),
            // A shared copy, which a later move_mount can attach
            ("open_tree_attr", Some("OPEN_TREE_CLONE"), shared, true),
            ("open_tree_attr", Some("OPEN_TREE_CLONE"), None, false),
        ] {
            let attr = propagation.map_or_else(
                || named_symbol("NULL"),
                |propagation| {
                    Expression::Struct(HashMap::from([
                        ("attr_set".to_owned(), int_literal(0)),
                        ("attr_clr".to_owned(), int_literal(0)),
                        ("propagation".to_owned(), propagation),
                        ("userns_fd".to_owned(), int_literal(0)),
                    ]))
                },
            );
            let size = if attr.is_null() { 0 } else { 32 };
            let sc = make_syscall(
                name,
                vec![
                    named_symbol("AT_FDCWD"),
                    buf_expr(b"/mnt"),
                    flags.map_or_else(|| int_literal(0), named_symbol),
                    attr,
                    int_literal(size),
                ],
                0,
            );
            let mut expected = vec![read_target.clone()];
            if expect_shared {
                expected.insert(0, ProgramAction::HostMountNamespace);
            }
            assert_eq!(actions([sc]), expected);
        }
    }

    #[test]
    fn move_mount_set_group_acts_on_host_mount_namespace() {
        // The target joins the peer group of the source
        let sc = make_syscall(
            "move_mount",
            vec![
                named_symbol("AT_FDCWD"),
                buf_expr(b"/srv"),
                named_symbol("AT_FDCWD"),
                buf_expr(b"/mnt"),
                named_symbol("MOVE_MOUNT_SET_GROUP"),
            ],
            0,
        );
        assert_eq!(
            actions([sc]),
            [
                ProgramAction::HostMountNamespace,
                ProgramAction::Read("/srv".into()),
                ProgramAction::Read("/mnt".into()),
            ]
        );
    }

    #[test]
    fn mount_calls_read_paths() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let [src, dst, src_link, dst_link, dangling_link] =
            ["src", "dst", "src_link", "dst_link", "dangling_link"]
                .map(|name| temp_dir.path().join(name));
        fs::create_dir(&src).unwrap();
        fs::create_dir(&dst).unwrap();
        unix::fs::symlink(&src, &src_link).unwrap();
        unix::fs::symlink(&dst, &dst_link).unwrap();
        unix::fs::symlink(temp_dir.path().join("absent"), &dangling_link).unwrap();
        let src_arg = buf_expr(src_link.as_os_str().as_bytes());
        let dst_arg = buf_expr(dst_link.as_os_str().as_bytes());
        let move_mount = |from: Expression, flags: Expression| {
            vec![
                named_symbol("AT_FDCWD"),
                from,
                named_symbol("AT_FDCWD"),
                dst_arg.clone(),
                flags,
            ]
        };
        let mount = |source: Expression, flags: Expression| {
            vec![
                source,
                dst_arg.clone(),
                named_symbol("NULL"),
                flags,
                named_symbol("NULL"),
            ]
        };
        let fsconfig = |cmd: &str, key: Expression, value: Expression| {
            vec![
                int_literal(3),
                named_symbol(cmd),
                key,
                value,
                int_literal(0),
            ]
        };
        let qcmd =
            |cmd: &str| macro_expr("QCMD", vec![named_symbol(cmd), named_symbol("USRQUOTA")]);
        for (name, args, reads) in [
            ("chroot", vec![src_arg.clone()], vec![&src_link, &src]),
            // 32-bit call without flags
            ("umount", vec![dst_arg.clone()], vec![&dst_link, &dst]),
            // Each path followed with its own flag
            (
                "move_mount",
                move_mount(src_arg.clone(), int_literal(0)),
                vec![&src_link, &dst_link],
            ),
            (
                "move_mount",
                move_mount(src_arg.clone(), named_symbol("MOVE_MOUNT_F_SYMLINKS")),
                vec![&src_link, &src, &dst_link],
            ),
            (
                "move_mount",
                move_mount(src_arg.clone(), named_symbol("MOVE_MOUNT_T_SYMLINKS")),
                vec![&src_link, &dst_link, &dst],
            ),
            // An empty path names its descriptor, and a relative one resolves against its own
            (
                "move_mount",
                vec![
                    fd_expr(3, &src),
                    buf_expr(b""),
                    fd_expr(4, &dst),
                    buf_expr(b"."),
                    named_symbol("MOVE_MOUNT_F_EMPTY_PATH"),
                ],
                vec![&src, &dst],
            ),
            // The source of a bind, a move or a new mount, but not of a remount or a propagation change
            (
                "mount",
                mount(src_arg.clone(), binary_or_flags(&["MS_BIND", "MS_REC"])),
                vec![&dst_link, &dst, &src_link, &src],
            ),
            // A bind takes precedence over a propagation change
            (
                "mount",
                mount(src_arg.clone(), binary_or_flags(&["MS_BIND", "MS_PRIVATE"])),
                vec![&dst_link, &dst, &src_link, &src],
            ),
            (
                "mount",
                mount(src_arg.clone(), named_symbol("MS_MOVE")),
                vec![&dst_link, &dst, &src_link, &src],
            ),
            (
                "mount",
                mount(
                    src_arg.clone(),
                    binary_or_flags(&["MS_RDONLY", "MS_REMOUNT", "MS_BIND"]),
                ),
                vec![&dst_link, &dst],
            ),
            (
                "mount",
                mount(
                    buf_expr(b"none"),
                    binary_or_flags(&["MS_MOVE", "MS_REC", "MS_PRIVATE"]),
                ),
                vec![&dst_link, &dst],
            ),
            (
                "mount",
                mount(src_arg.clone(), named_symbol("MS_RDONLY")),
                vec![&dst_link, &dst, &src_link, &src],
            ),
            // A new mount source naming no path is a label
            (
                "mount",
                mount(buf_expr(b"tmpfs"), int_literal(0)),
                vec![&dst_link, &dst],
            ),
            // The source parameter of a filesystem context, when it names a path
            (
                "fsconfig",
                fsconfig("FSCONFIG_SET_STRING", buf_expr(b"source"), src_arg.clone()),
                vec![&src_link, &src],
            ),
            (
                "fsconfig",
                fsconfig(
                    "FSCONFIG_SET_STRING",
                    buf_expr(b"source"),
                    buf_expr(b"tmpfs"),
                ),
                vec![],
            ),
            // An absent source, symlink included
            (
                "fsconfig",
                fsconfig(
                    "FSCONFIG_SET_STRING",
                    buf_expr(b"source"),
                    buf_expr(dangling_link.as_os_str().as_bytes()),
                ),
                vec![],
            ),
            (
                "fsconfig",
                fsconfig("FSCONFIG_SET_STRING", buf_expr(b"label"), src_arg.clone()),
                vec![&src_link, &src],
            ),
            (
                "fsconfig",
                fsconfig("FSCONFIG_SET_FLAG", buf_expr(b"ro"), named_symbol("NULL")),
                vec![],
            ),
            (
                "fsconfig",
                fsconfig(
                    "FSCONFIG_CMD_CREATE",
                    named_symbol("NULL"),
                    named_symbol("NULL"),
                ),
                vec![],
            ),
            // The device, and the quota file of Q_QUOTAON
            (
                "quotactl",
                vec![
                    qcmd("Q_QUOTAON"),
                    dst_arg.clone(),
                    named_symbol("QFMT_VFS_V0"),
                    src_arg.clone(),
                ],
                vec![&src_link, &src, &dst_link, &dst],
            ),
            (
                "quotactl",
                vec![
                    qcmd("Q_GETQUOTA"),
                    dst_arg.clone(),
                    int_literal(1000),
                    int_literal(0x7fe5_8fbc_12f0),
                ],
                vec![&dst_link, &dst],
            ),
            (
                "quotactl",
                vec![qcmd("Q_SYNC"), named_symbol("NULL")],
                vec![],
            ),
        ] {
            let mut expected: Vec<_> = reads
                .into_iter()
                .map(|path| ProgramAction::Read(path.clone()))
                .collect();
            expected.push(ProgramAction::Syscalls([name.into()].into()));
            // Relative labels resolve inside the temporary directory, where nothing has their name
            assert_eq!(
                summarize(
                    [Ok(syscall(name, args))],
                    ProgramState::new(temp_dir.path(), false)
                )
                .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn mount_option_values_read_paths() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let tmp = temp_dir.path().to_str().unwrap();
        let [dst, lower1, lower2, lower_link, colon, escaped, journal] = [
            "dst",
            "lower1",
            "lower2",
            "lower_link",
            "a:b",
            "c:d,e",
            "lower1/journal",
        ]
        .map(|name| temp_dir.path().join(name));
        for dir in [&dst, &lower1, &lower2, &colon, &escaped] {
            fs::create_dir(dir).unwrap();
        }
        unix::fs::symlink(&lower2, &lower_link).unwrap();
        let assert_reads = |name: &str, args: Vec<Expression>, reads: Vec<&PathBuf>| {
            let mut expected: Vec<_> = reads
                .into_iter()
                .map(|path| ProgramAction::Read(path.clone()))
                .collect();
            expected.push(ProgramAction::Syscalls([name.into()].into()));
            assert_eq!(
                summarize(
                    [Ok(syscall(name, args))],
                    ProgramState::new(temp_dir.path(), false)
                )
                .unwrap(),
                expected
            );
        };
        let mount = |flags: Expression, data: Expression| {
            vec![
                buf_expr(b"overlay"),
                buf_expr(dst.as_os_str().as_bytes()),
                buf_expr(b"overlay"),
                flags,
                data,
            ]
        };
        let fsconfig = |cmd: &str, key: &[u8], value: Expression, aux: Expression| {
            vec![int_literal(3), named_symbol(cmd), buf_expr(key), value, aux]
        };
        for (data, reads) in [
            // Each existing layer of a list, symlinks followed
            (
                format!("lowerdir={tmp}/lower1:{tmp}/lower_link"),
                vec![&dst, &lower1, &lower_link, &lower2],
            ),
            // Relative values resolve against the working directory
            (
                "upperdir=lower1,workdir=lower2".to_owned(),
                vec![&dst, &lower1, &lower2],
            ),
            // A missing path, and a flag naming an existing one
            (format!("lowerdir={tmp}/absent,lower1"), vec![&dst]),
            // A name holding `:`, whole or escaped, and holding an escaped `,`
            (format!("upperdir={tmp}/a:b"), vec![&dst, &colon]),
            (format!(r"upperdir={tmp}/c\:d\,e"), vec![&dst, &escaped]),
            (format!(r"upperdir={tmp}/c:d\,e"), vec![&dst, &escaped]),
            (
                format!(r"lowerdir={tmp}/lower1:{tmp}/c\:d\,e"),
                vec![&dst, &lower1, &escaped],
            ),
        ] {
            assert_reads(
                "mount",
                mount(int_literal(0), buf_expr(data.as_bytes())),
                reads,
            );
        }
        // A string value, whatever its key, commas included
        for (key, value, reads) in [
            ("lowerdir+", "lower_link", vec![&lower_link, &lower2]),
            ("source", "lower1", vec![&lower1]),
            ("upperdir", "c:d,e", vec![&escaped]),
        ] {
            let value = format!("{tmp}/{value}");
            assert_reads(
                "fsconfig",
                fsconfig(
                    "FSCONFIG_SET_STRING",
                    key.as_bytes(),
                    buf_expr(value.as_bytes()),
                    int_literal(0),
                ),
                reads,
            );
        }
        let device =
            |flags: Expression| mount(flags, buf_expr(format!("device={tmp}/lower1").as_bytes()));
        for (name, args, reads) in [
            // A remount parses its data, unless it only changes the flags of a bind mount
            (
                "mount",
                device(named_symbol("MS_REMOUNT")),
                vec![&dst, &lower1],
            ),
            (
                "mount",
                device(binary_or_flags(&["MS_REMOUNT", "MS_BIND"])),
                vec![&dst],
            ),
            // The data of a bind is not read
            (
                "mount",
                vec![
                    buf_expr(lower1.as_os_str().as_bytes()),
                    buf_expr(dst.as_os_str().as_bytes()),
                    named_symbol("NULL"),
                    named_symbol("MS_BIND"),
                    int_literal(0x7ffd_5a3c_1e40),
                ],
                vec![&dst, &lower1],
            ),
            // The visible values of cut data
            (
                "mount",
                mount(
                    int_literal(0),
                    Expression::Buffer(BufferExpression {
                        value: format!("lowerdir={tmp}/lower1:{tmp}/low").into_bytes(),
                        type_: BufferType::Unknown,
                        truncated: true,
                    }),
                ),
                vec![&dst, &lower1],
            ),
            // A path value, relative to its descriptor, whether it exists or not
            (
                "fsconfig",
                fsconfig(
                    "FSCONFIG_SET_PATH",
                    b"journal_path",
                    buf_expr(b"journal"),
                    fd_expr(4, &lower1),
                ),
                vec![&journal],
            ),
            (
                "fsconfig",
                fsconfig(
                    "FSCONFIG_SET_PATH",
                    b"journal_path",
                    buf_expr(b"lower_link"),
                    at_fdcwd_expr(tmp),
                ),
                vec![&lower_link, &lower2],
            ),
            (
                "fsconfig",
                fsconfig(
                    "FSCONFIG_SET_PATH_EMPTY",
                    b"journal_path",
                    buf_expr(b""),
                    fd_expr(4, &lower1),
                ),
                vec![&lower1],
            ),
            // A descriptor value names a file opened earlier
            (
                "fsconfig",
                fsconfig(
                    "FSCONFIG_SET_FD",
                    b"upperdir",
                    named_symbol("NULL"),
                    fd_expr(4, &lower1),
                ),
                vec![],
            ),
        ] {
            assert_reads(name, args, reads);
        }
    }

    #[test]
    fn open_for_writing_calls_write() {
        let _ = simple_logger::SimpleLogger::new().init();

        let temp_dir = tempfile::tempdir().unwrap();
        let file = temp_dir.path().join("file");
        let link = temp_dir.path().join("link");
        File::create(&file).unwrap();
        unix::fs::symlink(&file, &link).unwrap();
        let link_arg = buf_expr(link.as_os_str().as_bytes());
        let link_written = vec![
            ProgramAction::Read(link.clone()),
            ProgramAction::Write(file.clone()),
        ];
        for (name, args, path_actions) in [
            ("acct", vec![link_arg.clone()], link_written.clone()),
            ("acct", vec![named_symbol("NULL")], vec![]),
            ("swapoff", vec![link_arg.clone()], link_written.clone()),
            (
                "swapon",
                vec![link_arg.clone(), int_literal(0)],
                link_written.clone(),
            ),
            // A device
            (
                "swapon",
                vec![buf_expr(b"/dev/null"), named_symbol("SWAP_FLAG_DISCARD")],
                vec![ProgramAction::WriteSpecial("/dev/null".into())],
            ),
        ] {
            assert_eq!(
                summarize([Ok(syscall(name, args))], program_state()).unwrap(),
                [
                    path_actions,
                    vec![ProgramAction::Syscalls([name.into()].into())]
                ]
                .concat()
            );
        }
    }
}
