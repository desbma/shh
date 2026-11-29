//! Memory mapping syscall handlers

use super::{ExtractArg as _, HandlerError, SyscallHandler, fd_fs::fd_path, integer_arg};
use crate::{
    strace::Syscall,
    summarize::{ProgramState, action::ProgramAction},
};

/// Handler for syscalls requesting memory backed by huge pages
pub(crate) struct HugePageHandler {
    pub flags: usize,
    /// Flag requesting huge pages
    pub hugetlb: &'static str,
}

impl SyscallHandler for HugePageHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        _state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let flags = integer_arg(self.flags.extract(sc)?)?;
        if flags.is_flag_set(self.hugetlb) {
            actions.push(ProgramAction::HugePageMemoryMapping);
        }
        Ok(())
    }
}

/// Handler for mmap-like syscalls
pub(crate) struct MmapHandler {
    pub prot: usize,
    pub flags: Option<usize>,
    pub fd: Option<usize>,
}

impl SyscallHandler for MmapHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        _state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let prot = self.prot.extract(sc)?;
        let flags = self.flags.extract(sc)?;
        let fd = self.fd.extract(sc)?;

        let prot_val = integer_arg(prot)?;
        if let Some(flags) = flags {
            let flags = integer_arg(flags)?;
            if flags.is_flag_set("MAP_HUGETLB") {
                actions.push(ProgramAction::HugePageMemoryMapping);
            }
            if flags.is_flag_set("MAP_LOCKED") {
                actions.push(ProgramAction::LockMemoryMapping);
            }
        }
        if prot_val.is_flag_set("PROT_EXEC") {
            if let Some(path) = fd.and_then(fd_path) {
                actions.push(ProgramAction::Exec(path));
            }
            if sc.name.ends_with("mprotect") {
                actions.push(ProgramAction::MakeMemoryExecutable);
            } else if prot_val.is_flag_set("PROT_WRITE") {
                actions.push(ProgramAction::WriteExecuteMemoryMapping);
            }
        }
        Ok(())
    }
}

/// Handler for `shmat` syscall
pub(crate) struct ShmAtHandler {
    pub flags: usize,
}

impl SyscallHandler for ShmAtHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        _state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let flags = integer_arg(self.flags.extract(sc)?)?;
        if flags.is_flag_set("SHM_EXEC") {
            actions.push(ProgramAction::MakeMemoryExecutable);
        }
        Ok(())
    }
}

/// Handler for `shmctl` syscall
pub(crate) struct ShmCtlHandler {
    pub op: usize,
}

impl SyscallHandler for ShmCtlHandler {
    fn handle(
        &self,
        sc: &Syscall,
        actions: &mut Vec<ProgramAction>,
        _state: &mut ProgramState,
    ) -> Result<(), HandlerError> {
        let op = integer_arg(self.op.extract(sc)?)?;
        if op.is_any_flag_set(&["SHM_LOCK", "SHM_UNLOCK"]) {
            actions.push(ProgramAction::LockMemoryMapping);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        strace::Syscall,
        summarize::{
            handlers::tests::{
                actions, binary_or_flags, buf_expr, int_literal, make_syscall, named_symbol,
                summarize_syscall,
            },
            program_state,
            syscall_map::SYSCALL_MAP,
        },
    };

    #[test]
    fn memfd_create_handler_with_hugetlb() {
        let sc = make_syscall(
            "memfd_create",
            vec![buf_expr(b"test"), named_symbol("MFD_HUGETLB")],
            3,
        );
        assert_eq!(actions([sc]), vec![ProgramAction::HugePageMemoryMapping]);
    }

    #[test]
    fn memfd_create_handler_without_hugetlb() {
        let sc = make_syscall(
            "memfd_create",
            vec![buf_expr(b"test"), named_symbol("MFD_CLOEXEC")],
            3,
        );
        assert!(actions([sc]).is_empty());
    }

    #[test]
    fn memfd_create_handler_missing_flags() {
        let handler = SYSCALL_MAP["memfd_create"];
        let sc = make_syscall("memfd_create", vec![buf_expr(b"test")], 3);
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::SyscalllArgIndexOutOfBounds { .. })
        ));
        assert!(actions.is_empty());
    }

    /// Build an `mmap` call of a private anonymous mapping
    fn anon_mmap(prot: &[&str], flags: &[&str]) -> Syscall {
        make_syscall(
            "mmap",
            vec![
                named_symbol("NULL"),
                int_literal(4096),
                binary_or_flags(prot),
                binary_or_flags(&[&["MAP_PRIVATE", "MAP_ANONYMOUS"], flags].concat()),
                int_literal(-1),
                int_literal(0),
            ],
            0x7f00_0000_0000,
        )
    }

    #[test]
    fn mmap_handler_exec_only_prot() {
        assert!(actions([anon_mmap(&["PROT_EXEC"], &[])]).is_empty());
    }

    #[test]
    fn mmap_handler_exec_write_prot() {
        assert_eq!(
            actions([anon_mmap(&["PROT_EXEC", "PROT_WRITE"], &[])]),
            [ProgramAction::WriteExecuteMemoryMapping]
        );
    }

    #[test]
    fn mmap_handler_hugetlb_flag() {
        assert_eq!(
            actions([anon_mmap(&["PROT_READ"], &["MAP_HUGETLB"])]),
            [ProgramAction::HugePageMemoryMapping]
        );
    }

    #[test]
    fn mmap_handler_exec_hugetlb_flag() {
        assert_eq!(
            actions([anon_mmap(&["PROT_EXEC", "PROT_WRITE"], &["MAP_HUGETLB"])]),
            [
                ProgramAction::HugePageMemoryMapping,
                ProgramAction::WriteExecuteMemoryMapping
            ]
        );
    }

    #[test]
    fn mmap_handler_locked_flag() {
        assert_eq!(
            actions([anon_mmap(&["PROT_READ"], &["MAP_LOCKED"])]),
            [ProgramAction::LockMemoryMapping]
        );
    }

    #[test]
    fn mmap_handler_wrong_prot_index() {
        let handler = MmapHandler {
            prot: 5, // Wrong index
            flags: None,
            fd: None,
        };
        let sc = make_syscall(
            "mmap",
            vec![int_literal(0), int_literal(4096), named_symbol("PROT_READ")],
            0,
        );
        let mut actions = vec![];
        let mut state = program_state();

        let result = handler.handle(&sc, &mut actions, &mut state);
        assert!(matches!(
            result,
            Err(HandlerError::SyscalllArgIndexOutOfBounds { .. })
        ));
        assert!(actions.is_empty());
    }

    #[test]
    fn mmap_handler_wrong_flags_type() {
        let handler = SYSCALL_MAP["mmap"];
        let sc = make_syscall(
            "mmap",
            vec![
                named_symbol("NULL"),
                int_literal(4096),
                named_symbol("PROT_READ"),
                buf_expr(b"invalid"),
                int_literal(-1),
                int_literal(0),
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
    fn mprotect_exec() {
        for name in ["mprotect", "pkey_mprotect"] {
            for (prot, mut expected) in [
                (&["PROT_WRITE"][..], vec![]),
                (&["PROT_EXEC"], vec![ProgramAction::MakeMemoryExecutable]),
                (
                    &["PROT_EXEC", "PROT_WRITE"],
                    vec![ProgramAction::MakeMemoryExecutable],
                ),
            ] {
                let mut args = vec![
                    int_literal(0x1000),
                    int_literal(4096),
                    binary_or_flags(prot),
                ];
                if name == "pkey_mprotect" {
                    args.push(int_literal(-1));
                }
                expected.push(ProgramAction::Syscalls([name.into()].into()));
                assert_eq!(summarize_syscall(make_syscall(name, args, 0)), expected);
            }
        }
    }

    #[test]
    fn shmctl_handler_shm_lock() {
        let sc = make_syscall("shmctl", vec![int_literal(1), named_symbol("SHM_LOCK")], 0);
        assert_eq!(actions([sc]), vec![ProgramAction::LockMemoryMapping]);
    }

    #[test]
    fn shmctl_handler_shm_unlock() {
        let sc = make_syscall(
            "shmctl",
            vec![int_literal(1), named_symbol("SHM_UNLOCK")],
            0,
        );
        assert_eq!(actions([sc]), vec![ProgramAction::LockMemoryMapping]);
    }

    #[test]
    fn shmctl_handler_no_lock() {
        let sc = make_syscall("shmctl", vec![int_literal(1), named_symbol("SHM_STAT")], 0);
        assert!(actions([sc]).is_empty());
    }

    #[test]
    fn shmctl_handler_wrong_type() {
        let handler = SYSCALL_MAP["shmctl"];
        let sc = make_syscall("shmctl", vec![int_literal(1), buf_expr(b"invalid")], 0);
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
    fn shmget_hugetlb() {
        for (flags, expected) in [
            (binary_or_flags(&["IPC_CREAT", "SHM_NORESERVE"]), vec![]),
            (
                binary_or_flags(&["IPC_CREAT", "SHM_HUGETLB"]),
                vec![ProgramAction::HugePageMemoryMapping],
            ),
        ] {
            let sc = make_syscall(
                "shmget",
                vec![named_symbol("IPC_PRIVATE"), int_literal(2 << 20), flags],
                0,
            );
            assert_eq!(actions([sc]), expected);
        }
    }

    #[test]
    fn shmat_exec() {
        let _ = simple_logger::SimpleLogger::new().init();

        for (flags, mut expected) in [
            (int_literal(0), vec![]),
            (named_symbol("SHM_RDONLY"), vec![]),
            (
                named_symbol("SHM_EXEC"),
                vec![ProgramAction::MakeMemoryExecutable],
            ),
            (
                binary_or_flags(&["SHM_RDONLY", "SHM_EXEC"]),
                vec![ProgramAction::MakeMemoryExecutable],
            ),
        ] {
            expected.push(ProgramAction::Syscalls(["shmat".into()].into()));
            assert_eq!(
                summarize_syscall(make_syscall(
                    "shmat",
                    vec![int_literal(3), named_symbol("NULL"), flags],
                    0x7f00_0000_0000,
                )),
                expected
            );
        }
    }
}
