//! Strace invocation and output parsing

mod parser;
mod run;

use std::{
    collections::HashMap, fmt, io::BufRead as _, net::IpAddr, path::PathBuf, process::Command,
};

use nix::libc::pid_t;

#[cfg(test)]
pub(crate) use self::parser::{fd_link_metadata, parse_fd_metadata};
pub(crate) use self::{
    parser::{ProcessEvent, TraceItem},
    run::{INJECTED_FAILURES, Strace},
};

const STRACE_BIN: &str = if let Some(p) = option_env!("SHH_STRACE_BIN_PATH") {
    p
} else {
    "strace"
};

pub(crate) type SyscallName = ecow::EcoString;

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) struct Syscall {
    pub pid: pid_t,
    pub rel_ts: f64,
    pub name: SyscallName,
    pub args: Vec<Expression>,
    pub ret_val: Option<IntegerExpression>,
    pub ret_detail: Option<ReturnDetail>,
}

impl Syscall {
    /// Return the error name recorded for a failed call
    pub(crate) fn errno(&self) -> Option<&str> {
        self.ret_detail.as_ref()?.errno()
    }

    pub(crate) fn is_successful(&self) -> bool {
        self.ret_val
            .as_ref()
            .and_then(IntegerExpression::value)
            .is_some_and(|v| v >= 0)
    }
}

/// Text strace prints after a return value
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) enum ReturnDetail {
    /// Error name of a failed call
    Errno(String),
    /// Other decoded result
    Other(String),
}

impl ReturnDetail {
    /// Return the error name of a failed call
    pub(crate) fn errno(&self) -> Option<&str> {
        match self {
            Self::Errno(name) => Some(name),
            Self::Other(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) enum BufferType {
    AbstractPath,
    Unknown,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) struct IntegerExpression {
    pub value: IntegerExpressionValue,
    pub metadata: Option<Box<FdMetadata>>,
}

impl IntegerExpression {
    pub(crate) fn value(&self) -> Option<i64> {
        self.value.value()
    }
}

/// Description strace prints of the file a descriptor designates
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) enum FdMetadata {
    Namespace {
        type_: NamespaceType,
        inode: u64,
    },
    /// File of the filesystem tree
    Path(PathBuf),
    /// Pidfd, with the process it designates if strace sees it
    Pidfd(Option<pid_t>),
    /// Other file outside the filesystem tree, by the target of its procfs link, like `pipe:[1234]`
    Pseudo(PathBuf),
    Socket {
        /// Protocol, like `TCP`, or `socket` without details
        label: String,
        /// Protocol specific details, like the inode or addresses of the socket
        details: String,
        /// Address of the peer of a connected IP socket
        peer: Option<IpAddr>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) enum NamespaceType {
    Cgroup,
    Ipc,
    Mnt,
    Net,
    Pid,
    Time,
    User,
    Uts,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) struct BufferExpression {
    pub value: Vec<u8>,
    pub type_: BufferType,
    /// Bytes past the printed ones were left out
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) enum Expression {
    Buffer(BufferExpression),
    // The strace syntax can be ambiguous between array and set (ie sigset_t in sigprocmask),
    // so store both in this, and let the summary interpret
    Collection {
        complement: bool,
        // First element of tuple is index if explicitly set
        values: Vec<(Option<IntegerExpression>, Expression)>,
        // Elements past the printed ones were left out
        truncated: bool,
    },
    // Only used for strace pseudo macro invocations, see `test_macro_addr_arg` for an example
    DestinationAddress(String),
    Integer(IntegerExpression),
    MacAddress([u8; 6]),
    Struct(HashMap<String, Expression>),
}

impl Expression {
    pub(crate) fn metadata(&self) -> Option<&FdMetadata> {
        match self {
            Self::Integer(IntegerExpression { metadata, .. }) => metadata.as_deref(),
            _ => None,
        }
    }

    /// Check whether the expression is the `NULL` pointer
    pub(crate) fn is_null(&self) -> bool {
        matches!(
            self,
            Self::Integer(IntegerExpression {
                value: IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(s)),
                ..
            }) if s == "NULL"
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) enum IntegerExpressionValue {
    BinaryOr(Vec<IntegerExpressionValue>),
    BooleanAnd(Vec<IntegerExpressionValue>),
    Equality(Vec<IntegerExpressionValue>),
    LeftBitShift {
        bits: Box<IntegerExpressionValue>,
        shift: Box<IntegerExpressionValue>,
    },
    Literal(i64),
    LogicalNot(Box<IntegerExpressionValue>),
    Macro {
        name: String,
        args: Vec<Expression>,
    },
    Multiplication(Vec<IntegerExpressionValue>),
    NamedSymbol(NamedSymbol),
    Negation(Box<IntegerExpressionValue>),
    Substraction(Vec<IntegerExpressionValue>),
}

/// Symbolic constant name
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
#[expect(clippy::arbitrary_source_item_ordering)]
pub(crate) enum NamedSymbol {
    Unambiguous(String),
    /// Candidate names for a value several constants share
    Ambiguous(Vec<String>),
}

impl IntegerExpressionValue {
    pub(crate) fn is_flag_set(&self, flag: &str) -> bool {
        match self {
            IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(v)) => flag == v,
            IntegerExpressionValue::NamedSymbol(NamedSymbol::Ambiguous(vs)) => {
                vs.iter().any(|v| flag == v)
            }
            IntegerExpressionValue::BinaryOr(ces) => ces.iter().any(|ce| ce.is_flag_set(flag)),
            _ => false, // if it was a flag field, strace would have decoded it with named consts
        }
    }

    /// Check whether any of the given flags are set
    pub(crate) fn is_any_flag_set(&self, flags: &[&str]) -> bool {
        flags.iter().any(|flag| self.is_flag_set(flag))
    }

    pub(crate) fn flags(&self) -> Vec<String> {
        match self {
            IntegerExpressionValue::NamedSymbol(NamedSymbol::Unambiguous(v)) => vec![v.clone()],
            IntegerExpressionValue::NamedSymbol(NamedSymbol::Ambiguous(vs)) => vs.clone(),
            IntegerExpressionValue::BinaryOr(vs) => {
                vs.iter().flat_map(IntegerExpressionValue::flags).collect()
            }
            _ => vec![],
        }
    }

    pub(crate) fn value(&self) -> Option<i64> {
        match self {
            IntegerExpressionValue::BinaryOr(values) => values
                .iter()
                .map(Self::value)
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .reduce(|a, b| a | b),
            IntegerExpressionValue::BooleanAnd(values) => values
                .iter()
                .map(Self::value)
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .reduce(|a, b| i64::from((a != 0) && (b != 0))),
            IntegerExpressionValue::Equality(values) => values
                .iter()
                .map(Self::value)
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .reduce(|a, b| i64::from(a == b)),
            IntegerExpressionValue::LeftBitShift { bits, shift } => {
                Some(bits.value()? << shift.value()?)
            }
            IntegerExpressionValue::Literal(v) => Some(*v),
            IntegerExpressionValue::NamedSymbol(_)
            | IntegerExpressionValue::LogicalNot(_)
            | IntegerExpressionValue::Macro { .. } => None,
            IntegerExpressionValue::Negation(v) => Some(-v.value()?),
            IntegerExpressionValue::Multiplication(values) => values
                .iter()
                .map(Self::value)
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .reduce(|a, b| a * b),
            IntegerExpressionValue::Substraction(values) => values
                .iter()
                .map(Self::value)
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .reduce(|a, b| a - b),
        }
    }
}

#[derive(Ord, PartialOrd, Eq, PartialEq)]
pub(crate) struct StraceVersion {
    pub major: u16,
    pub minor: u16,
}

impl StraceVersion {
    pub(crate) const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    pub(crate) fn local_system() -> anyhow::Result<Self> {
        let output = Command::new(STRACE_BIN).arg("--version").output()?;
        anyhow::ensure!(
            output.status.success(),
            "strace invocation failed with code {:?}",
            output.status
        );
        let version_line = output
            .stdout
            .lines()
            .next()
            .ok_or_else(|| anyhow::anyhow!("Unable to get strace version"))??;
        let (major, minor) = version_line
            .rsplit_once(' ')
            .ok_or_else(|| anyhow::anyhow!("Unable to get strace version"))?
            .1
            .split_once('.')
            .ok_or_else(|| anyhow::anyhow!("Unable to get strace version"))?;
        Ok(Self {
            major: major.parse()?,
            minor: minor.parse()?,
        })
    }
}

impl fmt::Display for StraceVersion {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambiguous_named_symbol_flags() {
        let value = IntegerExpressionValue::NamedSymbol(NamedSymbol::Ambiguous(vec![
            "BTRFS_IOC_CLONE".to_owned(),
            "FICLONE".to_owned(),
        ]));
        assert!(value.is_flag_set("BTRFS_IOC_CLONE"));
        assert!(value.is_flag_set("FICLONE"));
        assert!(!value.is_flag_set("FIOCLEX"));
        assert_eq!(value.flags(), vec!["BTRFS_IOC_CLONE", "FICLONE"]);
    }
}

#[cfg(test)]
#[cfg(feature = "nightly")]
mod benchs {
    extern crate test;

    use std::{collections::HashMap, hash::Hash, ops::Deref};

    use test::Bencher;

    /// 32 most common syscall names from a 180MB gimp startup strace log
    const SC_NAMES: [&str; 32] = [
        "sched_yield",
        "futex",
        "read",
        "mmap",
        "openat",
        "close",
        "recvmsg",
        "fstat",
        "mprotect",
        "newfstatat",
        "rt_sigprocmask",
        "ppoll",
        "write",
        "poll",
        "epoll_ctl",
        "munmap",
        "access",
        "prctl",
        "statx",
        "set_robust_list",
        "rseq",
        "brk",
        "clone3",
        "madvise",
        "lseek",
        "fcntl",
        "writev",
        "rt_sigaction",
        "readlink",
        "recvfrom",
        "timerfd_settime",
        "epoll_pwait",
    ];

    /// Representative integer values from strace output that fit in i64:
    /// - small return values (0, -1, 3)
    /// - errno-like negative values (-11, -38)
    /// - medium values (flags, modes: 0o100644, 0x80000)
    /// - large pointer-like values from mmap (0x7f2fce8dc000)
    /// - `i64::MAX`
    const INT_VALUES: [i64; 14] = [
        0,
        -1,
        1,
        3,
        -11,
        -38,
        0o10_0644,
        0x80000,
        4096,
        0x7fff,
        0x0010_0000,
        0x7f2f_ce8d_c000,
        0x7f2b_44c3_31a8_0001, // large epoll data
        i64::MAX,
    ];

    /// Generic benchmark exercising Syscall.name field operations
    /// (creation, clone, comparison, `HashMap` keying)
    /// as done in the summarize path
    fn bench_syscall_name<S>(b: &mut Bencher)
    where
        S: Clone + Eq + Hash + Deref<Target = str> + for<'a> From<&'a str>,
    {
        b.iter(|| {
            // Simulate what summarize() does: create names, clone into HashMap, compare
            let mut stats: HashMap<S, u64> = HashMap::new();
            for _ in 0..1000 {
                for sc_name in &SC_NAMES {
                    // Simulate parser creating the name (From<&str>)
                    let sc_name: S = test::black_box(*sc_name).into();

                    // Simulate HashMap entry (clone + hash + eq)
                    stats
                        .entry(sc_name.clone())
                        .and_modify(|c| *c += 1)
                        .or_insert(1);

                    // Simulate handler lookup (deref + eq)
                    let _ = test::black_box(&*sc_name == "connect");

                    // Simulate ends_with check (like mprotect handler)
                    let _ = test::black_box(sc_name.ends_with("mprotect"));

                    // Simulate sc_name clone into action (like handlers do)
                    let _cloned = test::black_box(sc_name.clone());
                }
            }
            test::black_box(&stats);
        });
    }

    #[bench]
    fn bench_syscall_name_std_string(b: &mut Bencher) {
        bench_syscall_name::<String>(b);
    }

    #[bench]
    fn bench_syscall_name_compact_str(b: &mut Bencher) {
        bench_syscall_name::<compact_str::CompactString>(b);
    }

    #[bench]
    fn bench_syscall_name_smol_str(b: &mut Bencher) {
        bench_syscall_name::<smol_str::SmolStr>(b);
    }

    #[bench]
    fn bench_syscall_name_ecow(b: &mut Bencher) {
        bench_syscall_name::<ecow::EcoString>(b);
    }

    /// Benchmark integer literal operations using i128:
    /// (creation, clone, comparison, arithmetic, conversion)
    /// as done in the parsing and summarize paths
    #[bench]
    fn bench_int_literal_i128(b: &mut Bencher) {
        let values: Vec<i128> = INT_VALUES.iter().map(|v| i128::from(*v)).collect();
        b.iter(|| {
            for _ in 0..1000 {
                for val in &values {
                    let v = test::black_box(*val);
                    let v2 = test::black_box(v);

                    // Comparison with -1 (call retention)
                    let _ = test::black_box(v != -1);
                    // Comparison with 0 (BooleanAnd logic)
                    let _ = test::black_box(v != 0);
                    // Bitwise OR (BinaryOr variant)
                    let _ = test::black_box(v | v2);
                    // Subtraction (Substraction variant)
                    let _ = test::black_box(v - v2);
                    // Multiplication (Multiplication variant)
                    let _ = test::black_box(v * v2);
                    // Conversion (as done in handlers via try_from)
                    let _ = test::black_box(i32::try_from(v));
                    let _ = test::black_box(u16::try_from(v));
                }
            }
        });
    }

    /// Benchmark integer literal operations using i64
    #[bench]
    fn bench_int_literal_i64(b: &mut Bencher) {
        let values: Vec<i64> = INT_VALUES.to_vec();
        b.iter(|| {
            for _ in 0..1000 {
                for val in &values {
                    let v = test::black_box(*val);
                    let v2 = test::black_box(v);

                    // Comparison with -1 (call retention)
                    let _ = test::black_box(v != -1);
                    // Comparison with 0 (BooleanAnd logic)
                    let _ = test::black_box(v != 0);
                    // Bitwise OR (BinaryOr variant)
                    let _ = test::black_box(v | v2);
                    // Subtraction (Substraction variant)
                    let _ = test::black_box(v - v2);
                    // Multiplication (Multiplication variant)
                    let _ = test::black_box(v * v2);
                    // Conversion (as done in handlers via try_from)
                    let _ = test::black_box(i32::try_from(v));
                    let _ = test::black_box(u16::try_from(v));
                }
            }
        });
    }
}
