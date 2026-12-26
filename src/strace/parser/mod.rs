//! Strace output parser

mod combinator;

use std::{
    collections::HashSet,
    fs::File,
    io::{BufRead, Write as _},
    path::Path,
};

use nix::libc::pid_t;

use self::combinator::parse_line;
#[cfg(test)]
pub(crate) use self::combinator::{fd_link_metadata, parse_fd_metadata};
use super::{Expression, IntegerExpression};
use crate::strace::{ReturnDetail, Syscall, SyscallName};

/// Item parsed from strace output
#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq))]
pub(crate) enum TraceItem {
    /// Switch of a process to a compat ABI for its next syscalls, like 32-bit x86 on `x86_64`
    CompatAbiSwitch,
    /// Fully parsed syscall (has a handler)
    Complete(Box<Syscall>),
    /// Only the syscall name and return detail were kept (no handler needed)
    Name {
        name: SyscallName,
        ret_detail: Option<ReturnDetail>,
    },
    Process(ProcessEvent),
}

/// Lifecycle event of a traced process or thread
#[derive(Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) enum ProcessEvent {
    /// End of a thread or process
    Exit { pid: pid_t },
    /// Successful exec by a thread other than its process leader
    Superseded { leader_pid: pid_t, exec_tid: pid_t },
}

pub(crate) struct LogParser {
    reader: Box<dyn BufRead>,
    log: Option<File>,
    buf: String,
    unfinished_syscalls: Vec<SyscallStart>,
    handled_syscalls: HashSet<&'static str>,
}

impl LogParser {
    pub(crate) fn new(
        reader: Box<dyn BufRead>,
        log_path: Option<&Path>,
        handled_syscalls: HashSet<&'static str>,
    ) -> anyhow::Result<Self> {
        let log = log_path
            .map(|p| File::options().create(true).append(true).open(p))
            .transpose()?;
        Ok(Self {
            reader,
            log,
            buf: String::new(),
            unfinished_syscalls: Vec::new(),
            handled_syscalls,
        })
    }
}

#[expect(clippy::large_enum_variant)]
#[derive(Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
enum ParseLineResult {
    /// This line was ignored
    /// (strace sometimes outputs complete garbage like '1008333      0.000045 ???( <unfinished ...>')
    Ignored,
    /// Successfully parsed trace line
    Parsed(ParsedLine),
}

#[derive(Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
enum ParsedLine {
    /// Switch of a process to another ABI for its next syscalls
    AbiSwitch {
        compat: bool,
    },
    /// Syscall name and return detail only
    Name {
        name: SyscallName,
        ret_detail: Option<ReturnDetail>,
    },
    Process(ProcessEvent),
    /// Complete syscall
    Syscall(Syscall),
    /// Previously unfinished syscall that is now finished
    SyscallEnd(SyscallEnd),
    /// Unfinished syscall
    SyscallStart(SyscallStart),
}

/// A syscall that has not returned yet
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) struct SyscallStart {
    /// Thread the call returns in
    pub pid: pid_t,
    pub name: SyscallName,
    pub args: Vec<Expression>,
}

impl SyscallStart {
    /// Merge a syscall start and end into a complete syscall
    pub(crate) fn end(self, end: SyscallEnd) -> Syscall {
        Syscall {
            pid: end.pid,
            rel_ts: end.rel_ts,
            name: self.name,
            args: self.args,
            ret_val: end.ret_val,
            ret_detail: end.ret_detail,
        }
    }
}

/// A syscall that ended
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) struct SyscallEnd {
    pub pid: pid_t,
    pub rel_ts: f64,
    pub name: SyscallName,
    pub ret_val: Option<IntegerExpression>,
    pub ret_detail: Option<ReturnDetail>,
}

impl Iterator for LogParser {
    type Item = anyhow::Result<TraceItem>;

    /// Yield the next trace item, skipping unparsable lines
    fn next(&mut self) -> Option<Self::Item> {
        let item = loop {
            self.buf.clear();
            let line = match self.reader.read_line(&mut self.buf) {
                Ok(0) => return None, // EOF
                Ok(_) => self.buf.trim_end(),
                Err(e) => return Some(Err(anyhow::Error::new(e).context("Failed to read line"))),
            };

            if line.ends_with(" ---") {
                // Signal received, not a syscall
                continue;
            }

            if let Some(log) = self.log.as_mut()
                && let Err(e) = writeln!(log, "{line}")
            {
                return Some(Err(e.into()));
            }

            match parse_line(line, &self.handled_syscalls) {
                Ok(ParseLineResult::Parsed(parsed)) => {
                    log::trace!("Parsed line: {line:?}");
                    match parsed {
                        ParsedLine::Syscall(sc) => {
                            break TraceItem::Complete(Box::new(sc));
                        }
                        ParsedLine::SyscallStart(sc) => {
                            self.unfinished_syscalls.push(sc);
                        }
                        ParsedLine::SyscallEnd(sc_end) => {
                            if let Some(unfinished_index) = self
                                .unfinished_syscalls
                                .iter()
                                .position(|sc| (sc.name == sc_end.name) && (sc.pid == sc_end.pid))
                            {
                                let sc_start =
                                    self.unfinished_syscalls.swap_remove(unfinished_index); // I fucking love Rust <3
                                break TraceItem::Complete(Box::new(sc_start.end(sc_end)));
                            }
                            log::warn!("Unable to find first part of syscall");
                        }
                        ParsedLine::Name { name, ret_detail } => {
                            break TraceItem::Name { name, ret_detail };
                        }
                        ParsedLine::Process(event) => break TraceItem::Process(event),
                        ParsedLine::AbiSwitch { compat: true } => break TraceItem::CompatAbiSwitch,
                        ParsedLine::AbiSwitch { compat: false } => {}
                    }
                }
                Ok(ParseLineResult::Ignored) => {
                    log::warn!("Ignored line: {line:?}");
                }
                Err(e) => {
                    // Some strace versions output inconsistent line formats, so we have to ignore some parsing errors
                    // log::error!("Failed to parse line: {line:?}");
                    // return Some(Err(e));
                    log::warn!("Failed to parse line ({e}): {line:?}");
                }
            }
        };
        Some(Ok(item))
    }
}

#[expect(clippy::shadow_unrelated)]
#[cfg(test)]
mod tests {
    use std::{ffi::OsStr, fmt::Write as _, io::Cursor, os::unix::ffi::OsStrExt as _};

    use pretty_assertions::assert_eq;

    use super::*;
    use crate::strace::{
        BufferExpression, BufferType, FdMetadata, IntegerExpressionValue, NamespaceType,
    };

    macro_rules! assert_snapshot {
        ($e:expr) => {
            insta::with_settings!({sort_maps => true}, {
                insta::assert_ron_snapshot!($e);
            });
        };
    }

    #[test]
    fn mmap() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "382944      0.000054 mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7f52a332e000",
                &HashSet::from(["mmap"]),
            ).unwrap()
        );

        assert_snapshot!(
            parse_line(
                "601646      0.000011 mmap(0x7f2fce8dc000, 1396736, PROT_READ|PROT_EXEC, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, 0x26000) = 0x7f2fce8dc000",
                &HashSet::from(["mmap"]),
            ).unwrap()
        );
    }

    #[test]
    fn access() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "382944      0.000036 access(\"\\x2f\\x65\\x74\\x63\\x2f\\x6c\\x64\\x2e\\x73\\x6f\\x2e\\x70\\x72\\x65\\x6c\\x6f\\x61\\x64\", R_OK) = -1 ENOENT (No such file or directory)",
                &HashSet::from(["access"]),
            ).unwrap()
        );
    }

    #[test]
    fn rt_sigaction() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "720313      0.000064 rt_sigaction(SIGTERM, {sa_handler=SIG_DFL, sa_mask=~[RTMIN RT_1], sa_flags=SA_RESTORER, sa_restorer=0x7f6da716c510}, NULL, 8) = 0",
                &HashSet::from(["rt_sigaction"]),
            ).unwrap()
        );
    }

    #[test]
    fn rt_sigprocmask() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "440663      0.002174 rt_sigprocmask(SIG_SETMASK, [], ~[KILL STOP RTMIN RT_1], 8) = 0",
                &HashSet::from(["rt_sigprocmask"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn kill_no_sig() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "51667      0.000002 kill(51668, 0)      = 0",
                &HashSet::from(["kill"])
            )
            .unwrap()
        );
    }

    #[test]
    fn pid_namespace_translation() {
        let _ = simple_logger::SimpleLogger::new().init();

        let handled = HashSet::from(["clone", "kill"]);
        for (annotated, normalized) in [
            (
                "23348 0.000046 clone(child_stack=NULL, flags=SIGCHLD) = 2 /* 23349 in strace's PID NS */",
                "23348 0.000046 clone(child_stack=NULL, flags=SIGCHLD) = 23349",
            ),
            (
                "25440 0.000050 kill(-2 /* 25441 in strace's PID NS */, 0) = 0",
                "25440 0.000050 kill(-25441, 0) = 0",
            ),
        ] {
            let expected = parse_line(normalized, &handled).unwrap();
            assert!(matches!(
                expected,
                ParseLineResult::Parsed(ParsedLine::Syscall(_))
            ));
            assert_eq!(parse_line(annotated, &handled).unwrap(), expected);
        }
    }

    #[test]
    fn newfstatat() {
        let _ = simple_logger::SimpleLogger::new().init();

        // Inode number above i64::MAX, as on some overlays
        assert_snapshot!(
            parse_line(
                "772627      0.000010 newfstatat(AT_FDCWD, \"\\x2f\\x61\\x2f\\x70\\x61\\x74\\x68\", {st_dev=makedev(0xfd, 0x1), st_ino=18446744073709551615, st_mode=S_IFDIR|0755, st_nlink=2, st_uid=1000, st_gid=1000, st_blksize=4096, st_blocks=112, st_size=53248, st_atime=1689948680 /* 2023-07-21T16:11:20.028467954+0200 */, st_atime_nsec=28467954, st_mtime=1692975712 /* 2023-08-25T17:01:52.252908565+0200 */, st_mtime_nsec=252908565, st_ctime=1692975712 /* 2023-08-25T17:01:52.252908565+0200 */, st_ctime_nsec=252908565}, 0) = 0",
                &HashSet::from(["newfstatat"]),
            ).unwrap()
        );
    }

    #[test]
    fn getrandom() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "815537      0.000017 getrandom(\"\\x42\\x18\\x81\\x90\\x40\\x63\\x1a\\x2c\", 8, GRND_NONBLOCK) = 8",
                &HashSet::from(["getrandom"]),
            ).unwrap()
        );
    }

    #[test]
    fn fstatfs() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "244841      0.000033 fstatfs(6, {f_type=EXT2_SUPER_MAGIC, f_bsize=4096, f_blocks=231830864, f_bfree=38594207, f_bavail=26799417, f_files=58957824, f_ffree=54942232, f_fsid={val=[0x511787a8, 0x92a74a52]}, f_namelen=255, f_frsize=4096, f_flags=ST_VALID|ST_NOATIME}) = 0",
                &HashSet::from(["fstatfs"]),
            ).unwrap()
        );

        assert_snapshot!(
            parse_line(
                "895683      0.000028 fstatfs(3, {f_type=PROC_SUPER_MAGIC, f_bsize=4096, f_blocks=0, f_bfree=0, f_bavail=0, f_files=0, f_ffree=0, f_fsid={val=[0, 0]}, f_namelen=255, f_frsize=4096, f_flags=ST_VALID|ST_NOSUID|ST_NODEV|ST_NOEXEC|ST_RELATIME}) = 0",
                &HashSet::from(["fstatfs"]),
            ).unwrap()
        );
    }

    #[test]
    fn open_relative() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "998518      0.000033 openat(AT_FDCWD<\\x2f\\x68\\x6f\\x6d\\x65\\x2f\\x6d\\x64\\x65\\x2f\\x73\\x72\\x63\\x2f\\x73\\x68\\x68>, \"\\x2e\\x2e\", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = 3<\\x2f\\x68\\x6f\\x6d\\x65\\x2f\\x6d\\x64\\x65\\x2f\\x73\\x72\\x63>",
                &HashSet::from(["openat"]),
            ).unwrap()
        );
    }

    #[test]
    fn truncated() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "28707      0.000194 sendto(15<\\x73\\x6f\\x63\\x6b\\x65\\x74\\x3a\\x5b\\x35\\x34\\x31\\x38\\x32\\x31\\x33\\x5d>, [{nlmsg_len=20, nlmsg_type=RTM_GETADDR, nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP, nlmsg_seq=1694010548, nlmsg_pid=0}, {ifa_family=AF_UNSPEC, ...}], 20, 0, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, 12) = 20",
                &HashSet::from(["sendto"]),
            ).unwrap()
        );

        assert_snapshot!(
            parse_line(
                "215947      0.000022 read(3, \"\\x12\\xef\"..., 832) = 832",
                &HashSet::from(["read"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn invalid() {
        let _ = simple_logger::SimpleLogger::new().init();

        // Bogus output ('{{', note the missing field name) that strace 5.10 can generate
        let res = parse_line(
            "57652      0.000071 sendto(19<\\x73\\x6f\\x63\\x6b\\x65\\x74\\x3a\\x5b\\x38\\x34\\x38\\x36\\x39\\x32\\x5d>, {{len=20, type=0x16 /* NLMSG_??? */, flags=NLM_F_REQUEST|0x300, seq=1697715709, pid=0}, \"\\x00\\x00\\x00\\x00\"}, 20, 0, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, 12) = 20",
            &HashSet::from(["sendto"]),
        );
        assert_eq!(res.unwrap(), ParseLineResult::Ignored);
    }

    #[test]
    fn bind() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "688129      0.000023 bind(4<\\x73\\x6f\\x63\\x6b\\x65\\x74\\x3a\\x5b\\x34\\x31\\x38\\x34\\x35\\x32\\x32\\x5d>, {sa_family=AF_UNIX, sun_path=@\"\\x62\\x31\\x39\\x33\\x64\\x30\\x62\\x30\\x63\\x63\\x64\\x37\\x30\\x35\\x66\\x39\\x2f\\x62\\x75\\x73\\x2f\\x73\\x79\\x73\\x74\\x65\\x6d\\x63\\x74\\x6c\\x2f\"}, 34) = 0",
                &HashSet::from(["bind"]),
            ).unwrap()
        );

        assert_snapshot!(
            parse_line(
                "132360      0.000022 bind(6<\\x73\\x6f\\x63\\x6b\\x65\\x74\\x3a\\x5b\\x38\\x31\\x35\\x36\\x39\\x33\\x5d>, {sa_family=AF_INET, sin_port=htons(8025), sin_addr=inet_addr(\"\\x31\\x32\\x37\\x2e\\x30\\x2e\\x30\\x2e\\x31\")}, 16) = 0",
                &HashSet::from(["bind"]),
            ).unwrap()
        );
    }

    #[test]
    fn multiplication() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "85195      0.000038 prlimit64(0, RLIMIT_NOFILE, {rlim_cur=512*1024, rlim_max=512*1024}, NULL) = 0",
                &HashSet::from(["prlimit64"]),
            ).unwrap()
        );
    }

    #[test]
    fn epoll() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "114586      0.000075 epoll_ctl(3<\\x61\\x6e\\x6f\\x6e\\x5f\\x69\\x6e\\x6f\\x64\\x65\\x3a\\x5b\\x65\\x76\\x65\\x6e\\x74\\x70\\x6f\\x6c\\x6c\\x5d>, EPOLL_CTL_ADD, 4<\\x73\\x6f\\x63\\x6b\\x65\\x74\\x3a\\x5b\\x37\\x33\\x31\\x35\\x39\\x38\\x5d>, {events=EPOLLIN, data={u32=4, u64=4}}) = 0",
                &HashSet::from(["epoll_ctl"]),
            ).unwrap()
        );

        assert_snapshot!(
            parse_line(
                "3487       0.000130 epoll_pwait(4<\\x61\\x6e\\x6f\\x6e\\x5f\\x69\\x6e\\x6f\\x64\\x65\\x3a\\x5b\\x65\\x76\\x65\\x6e\\x74\\x70\\x6f\\x6c\\x6c\\x5d>, [{events=EPOLLOUT, data={u32=833093633, u64=9163493471957811201}}, {events=EPOLLOUT, data={u32=800587777, u64=9163493471925305345}}], 128, 0, NULL, 0) = 2",
                &HashSet::from(["epoll_pwait"]),
            ).unwrap()
        );
    }

    #[test]
    fn interleave() {
        let _ = simple_logger::SimpleLogger::new().init();

        let lines = Cursor::new(
            "1       0.000001 select(4, [3], NULL, NULL, NULL <unfinished ...>
2       0.000002 clock_gettime(CLOCK_REALTIME, {tv_sec=1130322148, tv_nsec=3977000}) = 0
1       0.000003 <... select resumed>)      = 1 (in [3])",
        );
        let handled = HashSet::from(["select", "clock_gettime"]);
        let parser = LogParser::new(Box::new(lines), None, handled).unwrap();
        let syscalls: Vec<Syscall> = parser
            .into_iter()
            .map(|r| match r.unwrap() {
                TraceItem::Complete(sc) => *sc,
                item => panic!("{item:?}"),
            })
            .collect();

        assert_snapshot!(syscalls);
    }

    #[test]
    fn name_only() {
        let _ = simple_logger::SimpleLogger::new().init();

        // Complete syscall with unhandled name, and a return value above i64::MAX
        let result = parse_line(
            "5738       0.000035 lseek(6<\\x2f\\x61>, -10485760, SEEK_SET) = 18446744073699065856",
            &HashSet::from(["openat"]),
        )
        .unwrap();
        assert_snapshot!(result);

        // Resumed syscall with unhandled name
        let result = parse_line(
            "1       0.000003 <... select resumed>)      = 1 (in [3])",
            &HashSet::from(["openat"]),
        )
        .unwrap();
        assert_snapshot!(result);

        // Complete syscall with handled name still fully parsed
        let result = parse_line(
            "641342      0.000022 openat(AT_FDCWD, \"\\x2f\\x61\", O_RDONLY) = 3",
            &HashSet::from(["openat"]),
        )
        .unwrap();
        assert_snapshot!(result);
    }

    #[test]
    fn syscalls_yielded_by_iterator() {
        let _ = simple_logger::SimpleLogger::new().init();

        // Calls are yielded, failed or successful, complete, resumed or unhandled
        let lines = Cursor::new(
            "1       0.000001 rmdir(\"\\x2f\\x61\") = -1 EACCES (Permission denied)\n\
             1       0.000002 unlink(\"\\x2f\\x61\" <unfinished ...>\n\
             1       0.000003 <... unlink resumed>) = -1 EACCES (Permission denied)\n\
             1       0.000004 access(\"\\x2f\\x61\", R_OK) = -1 ENOENT (No such file or directory)\n\
             1       0.000005 sched_yield() = 0\n",
        );
        let handled = HashSet::from(["rmdir", "unlink"]);
        let parser = LogParser::new(Box::new(lines), None, handled).unwrap();
        let items: Vec<TraceItem> = parser.into_iter().collect::<Result<_, _>>().unwrap();

        let errno = |name: &str| Some(ReturnDetail::Errno(name.to_owned()));
        let full_failure = |name: &str, rel_ts, errno_name| {
            TraceItem::Complete(Box::new(Syscall {
                pid: 1,
                rel_ts,
                name: name.into(),
                args: vec![Expression::Buffer(BufferExpression {
                    value: b"/a".to_vec(),
                    type_: BufferType::Unknown,
                    truncated: false,
                })],
                ret_val: Some(IntegerExpression {
                    value: IntegerExpressionValue::Literal(-1),
                    metadata: None,
                }),
                ret_detail: errno(errno_name),
            }))
        };
        assert_eq!(
            items,
            vec![
                full_failure("rmdir", 1e-6, "EACCES"),
                full_failure("unlink", 3e-6, "EACCES"),
                TraceItem::Name {
                    name: "access".into(),
                    ret_detail: errno("ENOENT"),
                },
                TraceItem::Name {
                    name: "sched_yield".into(),
                    ret_detail: None,
                },
            ]
        );
    }

    #[test]
    fn process_events_yielded_by_iterator() {
        let _ = simple_logger::SimpleLogger::new().init();

        // Signal deliveries are skipped
        let lines = Cursor::new(
            "1534       0.000001 +++ exited with 0 +++\n\
             1532       0.000002 --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=1535, si_uid=1000, si_status=0, si_utime=0, si_stime=0} ---\n\
             1535       0.000003 +++ killed by SIGKILL +++\n\
             1540       0.000004 +++ killed by SIGABRT (core dumped) +++\n\
             1532       0.000005 +++ superseded by execve in pid 1533 +++\n",
        );
        let parser = LogParser::new(Box::new(lines), None, HashSet::new()).unwrap();
        let items: Vec<TraceItem> = parser.into_iter().collect::<Result<_, _>>().unwrap();
        assert_eq!(
            items,
            vec![
                TraceItem::Process(ProcessEvent::Exit { pid: 1534 }),
                TraceItem::Process(ProcessEvent::Exit { pid: 1535 }),
                TraceItem::Process(ProcessEvent::Exit { pid: 1540 }),
                TraceItem::Process(ProcessEvent::Superseded {
                    leader_pid: 1532,
                    exec_tid: 1533
                }),
            ]
        );
    }

    #[test]
    fn abi_switches_yielded_by_iterator() {
        let _ = simple_logger::SimpleLogger::new().init();

        // Switches back to the native ABI are skipped
        let lines = Cursor::new(
            "1884       0.000028 [ Process PID=1884 runs in 32 bit mode. ]\n\
             1884       0.000006 [ Process PID=1884 runs in 64 bit mode. ]\n\
             1889       0.000028 [ Process PID=1889 runs in x32 mode. ]\n",
        );
        let parser = LogParser::new(Box::new(lines), None, HashSet::new()).unwrap();
        let items: Vec<TraceItem> = parser.into_iter().collect::<Result<_, _>>().unwrap();
        assert_eq!(
            items,
            vec![TraceItem::CompatAbiSwitch, TraceItem::CompatAbiSwitch]
        );
    }

    #[test]
    fn thread_execve_yielded_after_superseded() {
        let _ = simple_logger::SimpleLogger::new().init();

        // A thread's execve starts under its thread ID and returns under the PID of its leader
        let lines = Cursor::new(
            "1533       0.000001 execve(\"\\x2f\\x78\", [\"\\x78\"], [] <pid changed to 1532 ...>\n\
             1532       0.000002 +++ superseded by execve in pid 1533 +++\n\
             1532       0.000003 <... execve resumed>) = 0\n",
        );
        let handled = HashSet::from(["execve"]);
        let ParseLineResult::Parsed(ParsedLine::Syscall(execve)) = parse_line(
            r#"1532       0.000003 execve("\x2f\x78", ["\x78"], []) = 0"#,
            &handled,
        )
        .unwrap() else {
            panic!("Expected a complete execve");
        };
        let parser = LogParser::new(Box::new(lines), None, handled).unwrap();
        let items: Vec<TraceItem> = parser.into_iter().collect::<Result<_, _>>().unwrap();
        assert_eq!(
            items,
            vec![
                TraceItem::Process(ProcessEvent::Superseded {
                    leader_pid: 1532,
                    exec_tid: 1533
                }),
                TraceItem::Complete(Box::new(execve)),
            ]
        );
    }

    #[test]
    fn getpid() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "641342      0.000022 getpid()           = 641314",
                &HashSet::from(["getpid"])
            )
            .unwrap()
        );
    }

    #[test]
    fn close() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "246722      0.000003 close(39<\\x2f\\x6d\\x65\\x6d\\x66\\x64\\x3a\\x6d\\x6f\\x7a\\x69\\x6c\\x6c\\x61\\x2d\\x69\\x70\\x63>(deleted)) = 0",
                &HashSet::from(["close"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn sched_getaffinity() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "231196      0.000017 sched_getaffinity(0, 512, [0 1 2 3 4 5 6 7]) = 8",
                &HashSet::from(["sched_getaffinity"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn execve() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "1234      0.000000 execve(\"\\x12\", [\"\\x34\"], [\"\\x56\"]) = 0",
                &HashSet::from(["execve"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn ioctl() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "34274      0.000058 ioctl(1<\\x2f\\x64\\x65\\x76\\x2f\\x70\\x74\\x73\\x2f\\x30>, TCSETSW, {c_iflag=ICRNL|IXON|IUTF8, c_oflag=NL0|CR0|TAB0|BS0|VT0|FF0|OPOST|ONLCR, c_cflag=B38400|CS8|CREAD, c_lflag=ISIG|ICANON|ECHO|ECHOE|ECHOK|IEXTEN|ECHOCTL|ECHOKE, c_line=N_TTY, c_cc=[[VINTR]=0x3, [VQUIT]=0x1c, [VERASE]=0x7f, [VKILL]=0x15, [VEOF]=0x4, [VTIME]=0, [VMIN]=0x1, [VSWTC]=0, [VSTART]=0x11, [VSTOP]=0x13, [VSUSP]=0x1a, [VEOL]=0, [VREPRINT]=0x12, [VDISCARD]=0xf, [VWERASE]=0x17, [VLNEXT]=0x16, [VEOL2]=0, [17]=0, [18]=0]}) = 0",
                &HashSet::from(["ioctl"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn in_out_args() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "664767      0.000014 clone3({flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, child_tid=0x7f3b7c000990, parent_tid=0x7f3b7c000990, exit_signal=0, stack=0x7f3b7b800000, stack_size=0x7ff880, tls=0x7f3b7c0006c0} => {parent_tid=[664773]}, 88) = 664773",
                &HashSet::from(["clone3"]),
            )
            .unwrap()
        );

        assert_snapshot!(
            parse_line(
                "237494      0.000026 getpeername(3, {sa_family=AF_UNIX, sun_path=@\"\\x6e\\x6f\\x70\\x65\"}, [124 => 20]) = 0",
                &HashSet::from(["getpeername"]),
            )
            .unwrap()
        );

        // Note: not a real strace line
        assert_snapshot!(
            parse_line(
                "176051      0.000020 recvmsg(3, {msg_namelen=128 => 16, msg_controllen=56, msg_flags=0}, 0) = 64",
                &HashSet::from(["recvmsg"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn named_args() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "714433      0.000035 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f3f3c2f5090) = 714434",
                &HashSet::from(["clone"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn bitshift() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "794046      0.000024 capset({version=_LINUX_CAPABILITY_VERSION_3, pid=0}, {effective=1<<CAP_SYS_CHROOT, permitted=1<<CAP_SYS_CHROOT, inheritable=0}) = 0",
                &HashSet::from(["capset"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn macro_addr_arg() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "813299      0.000023 connect(93, {sa_family=AF_INET6, sin6_port=htons(0), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, \"\\x12\\x34\", &sin6_addr), sin6_scope_id=0}, 28) = 0",
                &HashSet::from(["connect"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn wait() {
        let _ = simple_logger::SimpleLogger::new().init();
        assert_snapshot!(
            parse_line(
                "30192      0.000010 wait4(30247, [{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 30247",
                &HashSet::from(["wait4"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn ret_code() {
        let _ = simple_logger::SimpleLogger::new().init();
        assert_snapshot!(
            parse_line(
                r#"39270      0.000020 connect(11<\x73\x6f\x63\x6b\x65\x74\x3a\x5b\x32\x31\x34\x31\x30\x37\x5d>, {sa_family=AF_INET, sin_port=htons(4321), sin_addr=inet_addr("\x31\x2e\x32\x2e\x33\x2e\x34")}, 16) = -1 EINPROGRESS (Operation now in progress)"#,
                &HashSet::from(["connect"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn erestartsys() {
        let _ = simple_logger::SimpleLogger::new().init();
        assert_snapshot!(
            parse_line(
                "121009      0.000004 futex(0x574cd7b0cd00, FUTEX_WAIT_PRIVATE, 6, NULL) = ? ERESTARTSYS (To be restarted if SA_RESTART is set)",
                &HashSet::new(),
            )
            .unwrap()
        );
    }
    #[test]
    fn empty_flag_set() {
        let _ = simple_logger::SimpleLogger::new().init();
        assert_snapshot!(
            parse_line(
                r"1284       0.000033 ioctl(23<\x2f\x64\x65\x76\x2f\x70\x74\x73\x2f\x30>, TCSETS2, {c_iflag=, c_oflag=NL0|CR0|TAB0|BS0|VT0|FF0|OPOST|ONLCR, c_cflag=B38400|CS8|CREAD, c_lflag=ECHOE|ECHOK|ECHOCTL|ECHOKE, c_line=N_TTY, c_cc=[[VINTR]=0x3, [VQUIT]=0x1c, [VERASE]=0x7f, [VKILL]=0x15, [VEOF]=0x4, [VTIME]=0, [VMIN]=0x1, [VSWTC]=0, [VSTART]=0x11, [VSTOP]=0x13, [VSUSP]=0x1a, [VEOL]=0, [VREPRINT]=0x12, [VDISCARD]=0xf, [VWERASE]=0x17, [VLNEXT]=0x16, [VEOL2]=0, [17]=0, [18]=0], c_ispeed=38400, c_ospeed=38400}) = 0",
                &HashSet::from(["ioctl"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn flag_set_trailing_or() {
        let _ = simple_logger::SimpleLogger::new().init();
        assert_snapshot!(
            parse_line(
                r"965        0.000027 ioctl(0<\x2f\x64\x65\x76\x2f\x70\x74\x73\x2f\x30>, TCSETS2, {c_iflag=, c_oflag=NL0|CR0|TAB0|BS0|VT0|FF0|, c_cflag=B38400|CS8|CREAD, c_lflag=ECHOE|ECHOK|ECHOCTL|ECHOKE, c_line=N_TTY, c_cc=[[VINTR]=0x3, [VQUIT]=0x1c, [VERASE]=0x7f, [VKILL]=0x15, [VEOF]=0x4, [VTIME]=0, [VMIN]=0x1, [VSWTC]=0, [VSTART]=0x11, [VSTOP]=0x13, [VSUSP]=0x1a, [VEOL]=0, [VREPRINT]=0x12, [VDISCARD]=0xf, [VWERASE]=0x17, [VLNEXT]=0x16, [VEOL2]=0, [17]=0, [18]=0], c_ispeed=38400, c_ospeed=38400}) = 0",
                &HashSet::from(["ioctl"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn ambiguous_named_symbol() {
        let _ = simple_logger::SimpleLogger::new().init();
        assert_snapshot!(
            parse_line(
                r"105350      0.000049 ioctl(4<\x2f\x74\x6d\x70\x2f\x2e\x74\x6d\x70\x6e\x38\x48\x35\x53\x37\x2e\x64\x73\x74>, BTRFS_IOC_CLONE or FICLONE, 3) = -1 EOPNOTSUPP (Operation not supported)",
                &HashSet::from(["ioctl"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn char_literal() {
        let _ = simple_logger::SimpleLogger::new().init();
        assert_snapshot!(
            parse_line(
                r"17266      0.000026 ioctl(8<\x2f\x64\x65\x76\x2f\x73\x67\x30>, SG_IO, {interface_id='S', dxfer_direction=0 /* SG_DXFER_??? */, cmd_len=0, cmdp=NULL, mx_sb_len=0, iovec_count=0, dxfer_len=0, timeout=0, flags=0, status=0, masked_status=0, msg_status=0, sb_len_wr=0, sbp=NULL, host_status=0, driver_status=0, resid=0, duration=0, info=0}) = -1 ENOTTY (Inappropriate ioctl for device)",
                &HashSet::from(["ioctl"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn negated_symbol() {
        let _ = simple_logger::SimpleLogger::new().init();
        assert_snapshot!(
            parse_line(
                r#"2358       0.000037 recvfrom(5<\x73\x6f\x63\x6b\x65\x74\x3a\x5b\x31\x30\x36\x32\x30\x38\x37\x36\x5d>, [{nlmsg_len=48, nlmsg_type=NLMSG_ERROR, nlmsg_flags=0, nlmsg_seq=2, nlmsg_pid=-410299790}, {error=-EPERM, msg=[{nlmsg_len=28, nlmsg_type=TASKSTATS, nlmsg_flags=NLM_F_REQUEST, nlmsg_seq=2, nlmsg_pid=-410299790}, {cmd=0x1, version=0}, [{nla_len=8, nla_type=0x1}, "\x01\x00\x00\x00"]]}], 16384, 0, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, [12]) = 48"#,
                &HashSet::from(["recvfrom"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn parenthesized_operand() {
        let _ = simple_logger::SimpleLogger::new().init();
        assert_snapshot!(
            parse_line(
                r#"1507       0.000033 sendmsg(3<\x73\x6f\x63\x6b\x65\x74\x3a\x5b\x31\x30\x36\x32\x30\x35\x39\x35\x5d>, {msg_name={sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, msg_namelen=12, msg_iov=[{iov_base=[{nlmsg_len=72, nlmsg_type=SOCK_DIAG_BY_FAMILY, nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP, nlmsg_seq=123456, nlmsg_pid=0}, {sdiag_family=AF_INET, sdiag_protocol=IPPROTO_TCP, idiag_ext=1<<(INET_DIAG_INFO-1)|1<<(INET_DIAG_VEGASINFO-1)|1<<(INET_DIAG_CONG-1), idiag_states=1<<TCP_ESTABLISHED|1<<TCP_SYN_SENT|1<<TCP_FIN_WAIT1|1<<TCP_FIN_WAIT2|1<<TCP_CLOSE_WAIT|1<<TCP_LAST_ACK|1<<TCP_CLOSING|1<<TCP_NEW_SYN_RECV|1<<TCP_BOUND_INACTIVE|0x1, id={idiag_sport=htons(0), idiag_dport=htons(0), idiag_src=inet_addr("\x30\x2e\x30\x2e\x30\x2e\x30"), idiag_dst=inet_addr("\x30\x2e\x30\x2e\x30\x2e\x30"), idiag_if=0, idiag_cookie=[0, 0]}}], iov_len=72}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, 0) = 72"#,
                &HashSet::from(["sendmsg"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn or_starting_with_shift() {
        let _ = simple_logger::SimpleLogger::new().init();
        assert_snapshot!(
            parse_line(
                r"1731       0.000044 sendto(3<\x73\x6f\x63\x6b\x65\x74\x3a\x5b\x31\x30\x35\x39\x31\x34\x34\x33\x5d>, [{nlmsg_len=20, nlmsg_type=NFNL_SUBSYS_NFTABLES<<8|NFT_MSG_GETGEN, nlmsg_flags=NLM_F_REQUEST, nlmsg_seq=0, nlmsg_pid=0}, {nfgen_family=AF_UNSPEC, version=NFNETLINK_V0, res_id=htons(0)}], 20, 0, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, 12) = 20",
                &HashSet::from(["sendto"]),
            )
            .unwrap()
        );
    }

    #[test]
    fn logical_not() {
        let _ = simple_logger::SimpleLogger::new().init();

        assert_snapshot!(
            parse_line(
                "3479       0.000026 prctl(PR_SET_TAGGED_ADDR_CTRL, !PR_TAGGED_ADDR_ENABLE|PR_MTE_TCF_NONE, 0, 0, 0) = -1 EINVAL (Invalid argument)",
                &HashSet::from(["prctl"]),
            )
            .unwrap()
        );

        assert_snapshot!(
            parse_line(
                "3479       0.000023 prctl(PR_RISCV_V_SET_CONTROL, PR_RISCV_V_VSTATE_CTRL_DEFAULT|PR_RISCV_V_VSTATE_CTRL_DEFAULT<<2|!PR_RISCV_V_VSTATE_CTRL_INHERIT) = -1 EINVAL (Invalid argument)",
                &HashSet::from(["prctl"]),
            )
            .unwrap()
        );
    }

    /// Parse a `dup` call of a descriptor to another, both with the same metadata
    fn parse_dup(metadata: &str) -> ParseLineResult {
        parse_line(
            &format!("14384      0.000010 dup(3<{metadata}>) = 4<{metadata}>"),
            &HashSet::from(["dup"]),
        )
        .unwrap()
    }

    /// Build the `dup` call of descriptor 3 to descriptor 4, both with the same metadata
    fn dup(metadata: &FdMetadata) -> ParseLineResult {
        let fd = |value| IntegerExpression {
            value: IntegerExpressionValue::Literal(value),
            metadata: Some(Box::new(metadata.clone())),
        };
        ParseLineResult::Parsed(ParsedLine::Syscall(Syscall {
            pid: 14384,
            rel_ts: 1e-5,
            name: "dup".into(),
            args: vec![Expression::Integer(fd(3))],
            ret_val: Some(fd(4)),
            ret_detail: None,
        }))
    }

    #[test]
    fn fd_details() {
        for (label, details, peer) in [
            ("UDP", "4951101", None),
            ("UDP", "127.0.0.1:41021", None),
            ("TCP", "127.0.0.1:41022->127.0.0.2:54817", Some("127.0.0.2")),
            ("TCPv6", "[::]:35791", None),
            (
                "TCPv6",
                "[::ffff:127.0.0.1]:35791->[::ffff:127.0.0.3]:35299",
                Some("::ffff:127.0.0.3"),
            ),
            ("UNIX-STREAM", r#"4913847,"\x2f\x74\x6d\x70\x2f\x73""#, None),
            (
                "UNIX-STREAM",
                r#"4913849->4913848,"\x2f\x74\x6d\x70\x2f\x73""#,
                None,
            ),
            ("NETLINK", "ROUTE:917", None),
            ("L2TP/IP", "4951101", None),
            // Socket without details
            ("socket", "4951101", None),
        ] {
            let metadata = FdMetadata::Socket {
                label: label.to_owned(),
                details: details.to_owned(),
                peer: peer.map(|p| p.parse().unwrap()),
            };
            assert_eq!(parse_dup(&format!("{label}:[{details}]")), dup(&metadata));
        }
        for (details, pid) in [
            ("pid:108", Some(108)),
            // Pidfds whose process strace does not see
            ("anon_inode:[pidfd]", None),
            ("pidfd:[3015]", None),
        ] {
            assert_eq!(parse_dup(details), dup(&FdMetadata::Pidfd(pid)));
        }
    }

    #[test]
    fn fd_link_targets() {
        for (target, metadata) in [
            ("/srv/data", FdMetadata::Path("/srv/data".into())),
            // A path shaped like a pseudo file
            (
                "/srv/data:[1234]",
                FdMetadata::Path("/srv/data:[1234]".into()),
            ),
            ("/memfd:x", FdMetadata::Pseudo("/memfd:x".into())),
            // A pidfd path that strace without pidfs support decodes as a file path
            ("pidfd:[3015]", FdMetadata::Pidfd(None)),
            ("pipe:[12334]", FdMetadata::Pseudo("pipe:[12334]".into())),
            (
                "anon_inode:[eventfd]",
                FdMetadata::Pseudo("anon_inode:[eventfd]".into()),
            ),
            (
                "anon_inode:inotify",
                FdMetadata::Pseudo("anon_inode:inotify".into()),
            ),
            (
                "socket:[1234]",
                FdMetadata::Socket {
                    label: "socket".to_owned(),
                    details: "1234".to_owned(),
                    peer: None,
                },
            ),
            (
                "net:[4026531840]",
                FdMetadata::Namespace {
                    type_: NamespaceType::Net,
                    inode: 4_026_531_840,
                },
            ),
            (
                "user:[4026531837]",
                FdMetadata::Namespace {
                    type_: NamespaceType::User,
                    inode: 4_026_531_837,
                },
            ),
        ] {
            let escaped = target.bytes().fold(String::new(), |mut escaped, b| {
                write!(escaped, "\\x{b:02x}").unwrap();
                escaped
            });
            assert_eq!(parse_dup(&escaped), dup(&metadata));
        }
    }

    #[test]
    fn non_utf8_fd_path() {
        let path = OsStr::from_bytes(b"/\xff");
        assert_eq!(parse_dup(r"\x2f\xff"), dup(&FdMetadata::Path(path.into())));
    }

    #[test]
    fn ret_details() {
        for (ret, ret_val, ret_detail) in [
            ("0", Some(0), None),
            (
                "-1 ENOENT (No such file or directory)",
                Some(-1),
                Some(ReturnDetail::Errno("ENOENT".to_owned())),
            ),
            (
                "? ERESTARTSYS (To be restarted if SA_RESTART is set)",
                None,
                Some(ReturnDetail::Errno("ERESTARTSYS".to_owned())),
            ),
            // Error without a name
            (
                "-1 (errno 1234)",
                Some(-1),
                Some(ReturnDetail::Other("(errno 1234)".to_owned())),
            ),
            (
                "1 (in [3])",
                Some(1),
                Some(ReturnDetail::Other("(in [3])".to_owned())),
            ),
        ] {
            assert_eq!(
                parse_line(
                    &format!("1       0.000001 rmdir(\"\\x2f\\x61\") = {ret}"),
                    &HashSet::from(["rmdir"]),
                )
                .unwrap(),
                ParseLineResult::Parsed(ParsedLine::Syscall(Syscall {
                    pid: 1,
                    rel_ts: 1e-6,
                    name: "rmdir".into(),
                    args: vec![Expression::Buffer(BufferExpression {
                        value: b"/a".to_vec(),
                        type_: BufferType::Unknown,
                        truncated: false,
                    })],
                    ret_val: ret_val.map(|value| IntegerExpression {
                        value: IntegerExpressionValue::Literal(value),
                        metadata: None,
                    }),
                    ret_detail,
                }))
            );
        }
    }
}

#[cfg(test)]
#[cfg(feature = "nightly")]
mod benchs {
    extern crate test;

    use std::io::BufReader;

    use test::Bencher;

    use super::*;

    #[bench]
    fn bench_parse_line(b: &mut Bencher) {
        let log_path = Path::new("strace.log");
        if !log_path.is_file() {
            return;
        }
        let log_lines: Vec<_> = BufReader::new(File::open(log_path).unwrap())
            .lines()
            .take(5000)
            .collect::<Result<_, _>>()
            .unwrap();

        let handled = crate::summarize::handled_syscall_names();

        b.iter(|| {
            log_lines
                .iter()
                .map(|l| parse_line(l, &handled))
                .for_each(drop);
        });
    }
}
