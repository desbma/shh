//! Integration tests for generated options

#[cfg(test)]
#[cfg(feature = "test-env-vm")]
mod tests {
    use std::{
        env, fs,
        io::BufRead as _,
        process::{Command, Stdio},
    };

    use insta::assert_snapshot;

    /// Path of the tested `shh` binary
    fn shh_bin() -> String {
        env::var("CARGO_BIN_EXE_shh").unwrap_or_else(|_| env!("CARGO_BIN_EXE_shh").to_owned())
    }

    /// Read the major and minor version of the running kernel
    fn kernel_version() -> (u32, u32) {
        let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
        let mut numbers = release.split('.').map(|n| n.parse().unwrap());
        (numbers.next().unwrap(), numbers.next().unwrap())
    }

    fn shh_run_options(to_run: &[&str]) -> String {
        // `--forking` makes `shh run` exit with the status of the command
        suggested_options(
            Command::new(shh_bin())
                .args(["run", "--forking", "--"])
                .args(to_run),
        )
    }

    /// Run a profiling command and extract the options it suggests
    fn suggested_options(cmd: &mut Command) -> String {
        const START_OPTION_OUTPUT_SNIPPET_PREFIX: &str =
            "-------- Start of suggested service options ";
        const END_OPTION_OUTPUT_SNIPPET_PREFIX: &str = "-------- End of suggested service options ";
        let output = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .unwrap();
        assert!(output.status.success());
        let mut has_end_marker = false;
        let opts: Vec<_> = output
            .stdout
            .lines()
            // Filter out delimiting lines while letting errors bubble up
            .skip_while(|r| {
                r.as_ref()
                    .is_ok_and(|l| !l.starts_with(START_OPTION_OUTPUT_SNIPPET_PREFIX))
            })
            .skip(1)
            .inspect(|r| {
                if r.as_ref()
                    .is_ok_and(|l| l.starts_with(END_OPTION_OUTPUT_SNIPPET_PREFIX))
                {
                    has_end_marker = true;
                }
            })
            .take_while(|r| {
                r.as_ref()
                    .map_or(true, |l| !l.starts_with(END_OPTION_OUTPUT_SNIPPET_PREFIX))
            })
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(has_end_marker);
        opts.join("\n")
    }

    #[test]
    fn run_true() {
        assert_snapshot!(shh_run_options(&["true"]));
    }

    #[test]
    fn run_missing_command() {
        for run_args in [
            &["--", "/nonexistent"][..],
            &["--drop-caps", "sys_ptrace", "--", "/nonexistent"],
            &["--argv0", "--", "/nonexistent", "alias"],
        ] {
            let output = Command::new(shh_bin())
                .arg("run")
                .args(run_args)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
        }
    }

    #[test]
    fn run_write_dev_null() {
        assert_snapshot!(shh_run_options(&["sh", "-c", ": > /dev/null"]));
    }

    #[test]
    fn run_ls_dev() {
        assert_snapshot!(shh_run_options(&["ls", "/dev"]));
    }

    #[test]
    fn run_ls_proc() {
        if kernel_version() >= (6, 15) {
            eprintln!("Kernel with CAP_PERFMON access to other process memory, skipping");
            return;
        }
        assert_snapshot!(shh_run_options(&["busybox", "ls", "/proc/1/"]));
    }

    #[test]
    fn run_read_cpuinfo() {
        assert_snapshot!(shh_run_options(&["cat", "/proc/cpuinfo"]));
    }

    #[test]
    fn run_read_kallsyms() {
        assert_snapshot!(shh_run_options(&["head", "/proc/kallsyms"]));
    }

    #[test]
    fn run_ls_modules() {
        assert_snapshot!(shh_run_options(&["ls", "/usr/lib/modules/"]));
    }

    #[test]
    fn run_dmesg() {
        assert_snapshot!(shh_run_options(&["dmesg"]));
    }

    #[test]
    fn run_systemctl() {
        // Profiling `su` would hide the options of `systemctl` behind its own
        let mut cmd = Command::new("su");
        cmd.args(["--shell", &shh_bin(), "--"])
            .arg(env::var("TEST_USER").unwrap())
            .args(["run", "--forking", "--", "systemctl", "--user"]);
        assert_snapshot!(suggested_options(&mut cmd));
    }

    #[test]
    fn run_ss() {
        if kernel_version() >= (6, 15) {
            eprintln!("Kernel with CAP_PERFMON access to other process memory, skipping");
            return;
        }
        assert_snapshot!(shh_run_options(&["ss", "-l"]));
    }

    #[test]
    fn run_mmap_wx() {
        assert_snapshot!(shh_run_options(&[
            "python3",
            "-c",
            "import mmap; mmap.mmap(-1, 4096, prot=mmap.PROT_WRITE|mmap.PROT_EXEC)"
        ]));
        assert_snapshot!(shh_run_options(&[
            "python3",
            "-c",
            "import mmap; mmap.mmap(-1, 4096, prot=mmap.PROT_WRITE)"
        ]));
    }

    #[test]
    fn run_sched_realtime() {
        assert_snapshot!(shh_run_options(&[
            "python3",
            "-c",
            "import os; os.sched_setscheduler(0, os.SCHED_RR, os.sched_param(os.sched_get_priority_min(os.SCHED_RR)))"
        ]));
        assert_snapshot!(shh_run_options(&[
            "python3",
            "-c",
            "import os; os.sched_setscheduler(0, os.SCHED_IDLE, os.sched_param(0))"
        ]));
    }

    #[test]
    fn run_bind() {
        assert_snapshot!(shh_run_options(&[
            "python3",
            "-c",
            "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.bind((\"127.0.0.1\", 1234))"
        ]));
        assert_snapshot!(shh_run_options(&[
            "python3",
            "-c",
            "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.bind((\"127.0.0.1\", 1234))"
        ]));
    }

    #[test]
    fn run_sock_packet() {
        assert_snapshot!(shh_run_options(&[
            "python3",
            "-c",
            "import socket; socket.socket(socket.AF_NETLINK, socket.SOCK_RAW)"
        ]));
        assert_snapshot!(shh_run_options(&[
            "python3",
            "-c",
            "import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW)"
        ]));
    }

    #[test]
    fn run_syslog() {
        assert_snapshot!(shh_run_options(&["dmesg", "-S"]));
    }

    #[test]
    fn run_mknod() {
        let tmp_dir = tempfile::tempdir().unwrap();
        let pipe_path = tmp_dir.path().join("pipe");
        assert_snapshot!(shh_run_options(&[
            "mknod",
            pipe_path.as_os_str().to_str().unwrap(),
            "p"
        ]));
        let dev_path = tmp_dir.path().join("dev");
        assert_snapshot!(shh_run_options(&[
            "mknod",
            dev_path.as_os_str().to_str().unwrap(),
            "b",
            "255",
            "255"
        ]));
    }

    #[test]
    fn run_ping_4() {
        assert_snapshot!(shh_run_options(&["ping", "-4", "-c", "1", "127.0.0.1"]));
    }

    #[test]
    fn run_ping_6() {
        assert_snapshot!(shh_run_options(&["ping", "-6", "-c", "1", "::1"]));
    }
}
