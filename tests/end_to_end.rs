//! End to end tests for the service hardening workflow

#[cfg(test)]
#[cfg(feature = "test-env-vm")]
mod tests {
    use std::{
        env, fs,
        process::Command,
        sync::LazyLock,
        thread,
        time::{Duration, Instant},
    };

    use assert_cmd::assert::OutputAssertExt as _;
    use predicates::prelude::{PredicateBooleanExt as _, predicate};

    static ALL_SHH_RUN_OPTS: LazyLock<Vec<Vec<&'static str>>> = LazyLock::new(all_shh_run_opts);

    const WAIT_TIMEOUT: Duration = Duration::from_secs(60);
    /// Extract of the warning about the reload commands of a profiled service
    const RELOAD_WARNING: &str = "reload it while it is profiled";

    fn shh_bin() -> String {
        env::var("CARGO_BIN_EXE_shh").unwrap_or_else(|_| env!("CARGO_BIN_EXE_shh").to_owned())
    }

    /// Generate all combinations of `shh` hardening args to test
    fn all_shh_run_opts() -> Vec<Vec<&'static str>> {
        let args_mode = vec![vec!["-m", "generic"], vec![], vec!["-m", "aggressive"]];
        let args_fs = vec![
            vec![],
            vec!["-w"],
            vec!["-w", "--merge-paths-threshold", "1"],
            vec!["-w", "--merge-paths-threshold", "2"],
            vec!["-w", "--merge-paths-threshold", "10"],
            vec!["-w", "--merge-paths-threshold", "100"],
        ];
        let args_fw = vec![vec![], vec!["-f"]];
        let mut combinations = Vec::with_capacity(args_mode.len() * args_fs.len() * args_fw.len());
        for arg_mode in &args_mode {
            for arg_fs in &args_fs {
                for arg_fw in &args_fw {
                    if arg_mode.get(1).is_some_and(|m| *m == "generic")
                        && (!arg_fs.is_empty() || !arg_fw.is_empty())
                    {
                        continue;
                    }
                    let mut args = Vec::with_capacity(arg_mode.len() + arg_fs.len() + arg_fw.len());
                    args.extend(arg_mode);
                    args.extend(arg_fs);
                    args.extend(arg_fw);
                    combinations.push(args);
                }
            }
        }
        combinations
    }

    /// Wait for a service to meet a condition
    fn wait_service(service_name: &str, expected: &str, condition: impl Fn() -> bool) {
        let start = Instant::now();
        while !condition() {
            if start.elapsed() >= WAIT_TIMEOUT {
                service_log(service_name);
                panic!("Timed out waiting for {service_name} to {expected}");
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Wait for a service to be active with no pending job (shh uses --no-block restarts and starts)
    fn wait_active(service_name: &str) {
        wait_service(service_name, "become active", || {
            // An active unit with a pending restart job still runs its previous instance
            let output = Command::new("systemctl")
                .args(["show", "-p", "ActiveState", "-p", "Job", service_name])
                .output()
                .unwrap();
            output.stdout == b"ActiveState=active\nJob=\n"
        });
    }

    /// Wait for a service to write a file
    fn wait_written(service_name: &str, path: &str) {
        wait_service(service_name, &format!("write {path:?}"), || {
            fs::metadata(path).is_ok_and(|m| m.len() > 0)
        });
    }

    fn service_log(service_name: &str) {
        let journalctl_output = Command::new("journalctl")
            .args(["-u", service_name, "--no-pager", "-n", "50"])
            .output()
            .unwrap();
        eprintln!(
            "journalctl -u {service_name}:\n{}",
            String::from_utf8_lossy(&journalctl_output.stdout)
        );
        let systemctl_output = Command::new("systemctl")
            .args(["status", service_name])
            .output()
            .unwrap();
        eprintln!(
            "systemctl status {service_name}:\n{}",
            String::from_utf8_lossy(&systemctl_output.stdout)
        );
    }

    /// Run a command acting on a service, printing the service logs if it fails
    fn assert_service_command_succeeds(command: &mut Command, service_name: &str) {
        let output = command.output().unwrap();
        if !output.status.success() {
            service_log(service_name);
        }
        output.assert().success();
    }

    fn finish_profile_without_restart(service_name: &str) {
        let args = ["service", "finish-profile", service_name, "--no-restart"];
        assert_service_command_succeeds(Command::new(shh_bin()).args(args), service_name);
    }

    fn daemon_reload() {
        Command::new("systemctl")
            .arg("daemon-reload")
            .assert()
            .success();
    }

    /// Compute the fragment directory name for a service
    fn fragment_dir(service_name: &str) -> String {
        if let Some(base) = service_name.split_once('@').map(|(b, _)| b) {
            format!("{base}@.service.d")
        } else {
            format!("{service_name}.service.d")
        }
    }

    /// Generic function to check hardening workflow for a service
    fn harden_service<F>(service_name: &str, checker: F, shh_opts_sets: &[Vec<&str>])
    where
        F: Fn(),
    {
        let bin = shh_bin();
        let frag_dir = fragment_dir(service_name);
        let hardening_fragment_path = format!("/etc/systemd/system/{frag_dir}/zz_shh-harden.conf");
        let profiling_fragment_path = format!("/run/systemd/system/{frag_dir}/zz_shh-profile.conf");

        for shh_opts in shh_opts_sets {
            eprintln!("shh service option: {}", shh_opts.join(" "));

            // Start service
            assert_service_command_succeeds(
                Command::new("systemctl").args(["start", service_name]),
                service_name,
            );

            // Pre check
            checker();

            // Start profiling (restarts service with --no-block)
            assert_service_command_succeeds(
                Command::new(&bin)
                    .args(["service", "start-profile", service_name])
                    .args(shh_opts),
                service_name,
            );
            wait_active(service_name);
            eprintln!("{}", fs::read_to_string(&profiling_fragment_path).unwrap());

            // Profiling check
            checker();

            // Finish profiling with auto-apply (restarts service with --no-block)
            assert_service_command_succeeds(
                Command::new(&bin).args(["service", "finish-profile", service_name, "-a"]),
                service_name,
            );
            assert!(!fs::exists(&profiling_fragment_path).unwrap());
            eprintln!("{}", fs::read_to_string(&hardening_fragment_path).unwrap());
            wait_active(service_name);

            // Post hardening check
            checker();

            // Reset service
            let status = Command::new(&bin)
                .args(["service", "reset", service_name])
                .status()
                .unwrap();
            assert!(status.success());

            // Verify hardening fragment is removed
            assert!(!fs::exists(&hardening_fragment_path).unwrap(),);
        }
    }

    #[test]
    fn harden_caddy() {
        fn checker() {
            let response = ureq::get("http://127.0.0.1/").call().unwrap();
            assert_eq!(response.status().as_u16(), 200);
            let html = response.into_body().read_to_string().unwrap();
            assert!(html.contains("<html"));
        }
        harden_service("caddy", checker, &ALL_SHH_RUN_OPTS);
    }

    /// Set up a weborf instance config and document root for testing
    fn setup_weborf_instance(instance: &str, port: u16) {
        let docroot = format!("/srv/www/{instance}");
        fs::create_dir_all(&docroot).unwrap();
        fs::write(
            format!("{docroot}/index.html"),
            "<html><body>shh-test</body></html>\n",
        )
        .unwrap();
        fs::create_dir_all("/etc/weborf.d").unwrap();
        fs::write(
            format!("/etc/weborf.d/{instance}"),
            format!("basedir={docroot}/\nport={port}\nuser=nobody\ngroup=nogroup\n"),
        )
        .unwrap();
    }

    /// Remove a weborf instance config and document root
    fn teardown_weborf_instance(instance: &str) {
        let _ = fs::remove_file(format!("/etc/weborf.d/{instance}"));
        let _ = fs::remove_dir_all(format!("/srv/www/{instance}"));
    }

    #[test]
    fn harden_weborf() {
        let instance = "shhtest";
        let port = 8888_u16;

        setup_weborf_instance(instance, port);

        let checker = || {
            let url = format!("http://127.0.0.1:{port}/");
            let start = Instant::now();
            let response = loop {
                match ureq::get(&url).call() {
                    Ok(response) => break response,
                    Err(ureq::Error::Io(e))
                        if e.kind() == std::io::ErrorKind::ConnectionRefused
                            && start.elapsed() < WAIT_TIMEOUT =>
                    {
                        eprintln!("Waiting for weborf to accept connections: {e}");
                        thread::sleep(Duration::from_millis(500));
                    }
                    Err(e) => panic!("weborf not reachable after {:?}: {e}", start.elapsed()),
                }
            };
            assert_eq!(response.status().as_u16(), 200);
            let html = response.into_body().read_to_string().unwrap();
            assert!(html.contains("shh-test"));
        };

        harden_service(&format!("weborf@{instance}"), checker, &ALL_SHH_RUN_OPTS);

        teardown_weborf_instance(instance);
    }

    #[test]
    fn refresh_backs_up_hardening_fragment() {
        let service_name = "shh-refresh-test";
        let unit_path = format!("/etc/systemd/system/{service_name}.service");
        let hardening_fragment_dir = format!("/etc/systemd/system/{service_name}.service.d");
        let profiling_fragment_dir = format!("/run/systemd/system/{service_name}.service.d");
        let hardening_fragment = "[Service]\nProtectHome=true\n";

        fs::write(&unit_path, "[Service]\nExecStart=/bin/sleep infinity\n").unwrap();
        fs::create_dir_all(&hardening_fragment_dir).unwrap();
        fs::write(
            format!("{hardening_fragment_dir}/zz_shh-harden.conf"),
            hardening_fragment,
        )
        .unwrap();
        daemon_reload();

        let before = jiff::Timestamp::now();
        let output = Command::new(shh_bin())
            // POSIX notation for a local time 9 hours ahead of UTC
            .env("TZ", "UTC-09")
            .args([
                "service",
                "start-profile",
                service_name,
                "--refresh",
                "--no-restart",
            ])
            .output()
            .unwrap();
        let after = jiff::Timestamp::now();
        assert!(output.status.success());

        let fragment_dir_entries: Vec<String> = fs::read_dir(&hardening_fragment_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        let expected_backup_names: Vec<String> = (before.as_second()..=after.as_second())
            .map(|second| {
                let timestamp = jiff::Timestamp::from_second(second).unwrap();
                format!(
                    "zz_shh-harden.conf.old.{suffix}",
                    suffix = timestamp.strftime("%Y%m%dT%H%M%SZ")
                )
            })
            .collect();
        assert_eq!(fragment_dir_entries.len(), 1);
        let backup_name = &fragment_dir_entries[0];
        assert!(expected_backup_names.contains(backup_name));
        assert_eq!(
            fs::read_to_string(format!("{hardening_fragment_dir}/{backup_name}")).unwrap(),
            hardening_fragment
        );

        fs::remove_file(&unit_path).unwrap();
        fs::remove_dir_all(&hardening_fragment_dir).unwrap();
        fs::remove_dir_all(&profiling_fragment_dir).unwrap();
        daemon_reload();
    }

    #[test]
    fn profile_fragment_tracer_capabilities() {
        // The profiling grants strace the capabilities the service lacks, and starts the command without them
        let service_name = "shh-caps-test";
        let unit_path = format!("/run/systemd/system/{service_name}.service");
        let profiling_fragment_dir = format!("/run/systemd/system/{service_name}.service.d");
        for (properties, capability_lines, drop_caps) in [
            (
                "",
                vec!["AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE"],
                Some("dac_read_search,sys_ptrace"),
            ),
            (
                "AmbientCapabilities=CAP_SYS_PTRACE",
                vec!["AmbientCapabilities=CAP_DAC_READ_SEARCH"],
                Some("dac_read_search"),
            ),
            (
                "AmbientCapabilities=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH",
                vec![],
                None,
            ),
            (
                "CapabilityBoundingSet=~CAP_SYS_PTRACE",
                vec![
                    "AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE",
                    "CapabilityBoundingSet=CAP_SYS_PTRACE",
                ],
                Some("dac_read_search,sys_ptrace"),
            ),
        ] {
            fs::write(
                &unit_path,
                format!("[Service]\n{properties}\nExecStart=/bin/sleep infinity\n"),
            )
            .unwrap();
            daemon_reload();
            assert!(
                Command::new(shh_bin())
                    .args(["service", "start-profile", service_name, "--no-restart"])
                    .status()
                    .unwrap()
                    .success()
            );

            let fragment =
                fs::read_to_string(format!("{profiling_fragment_dir}/zz_shh-profile.conf"))
                    .unwrap();
            let fragment_capability_lines: Vec<_> = fragment
                .lines()
                .filter(|l| {
                    l.starts_with("AmbientCapabilities=") || l.starts_with("CapabilityBoundingSet=")
                })
                .collect();
            assert_eq!(fragment_capability_lines, capability_lines);
            let exec_start = fragment
                .lines()
                .find(|l| l.starts_with("ExecStart=/"))
                .unwrap();
            assert_eq!(
                exec_start
                    .split_once(" --drop-caps ")
                    .and_then(|(_, args)| args.split(' ').next()),
                drop_caps
            );
            fs::remove_dir_all(&profiling_fragment_dir).unwrap();
        }
        fs::remove_file(&unit_path).unwrap();
        daemon_reload();
    }

    #[test]
    fn finish_profile_notify_main_pid() {
        // The unit's main process exits on stop before `shh run`, still tracing a child outside the unit
        const NOTIFY_MAIN_PID_SCRIPT: &str = include_str!("notify_main_pid.sh");
        let service_name = "shh-notify-test";
        let unit_path = format!("/run/systemd/system/{service_name}.service");
        let script_path = "/run/shh-notify-main-pid.sh";
        fs::write(script_path, NOTIFY_MAIN_PID_SCRIPT).unwrap();
        fs::write(
            &unit_path,
            format!("[Service]\nType=notify\nExecStart=/bin/sh {script_path}\n"),
        )
        .unwrap();
        daemon_reload();

        assert_service_command_succeeds(
            Command::new(shh_bin()).args(["service", "start-profile", service_name]),
            service_name,
        );
        wait_active(service_name);
        finish_profile_without_restart(service_name);

        fs::remove_file(&unit_path).unwrap();
        fs::remove_file(script_path).unwrap();
        daemon_reload();
    }

    #[test]
    fn profile_template_instances() {
        // Instances of a profiled template run at once, each with its own profile data, named with escapes
        let unit_path = "/run/systemd/system/shh-template-test@.service";
        let instances = [
            "shh-template-test@a",
            r"shh-template-test@b\x2dc",
            r"shh-template-test@d\x2fe",
        ];
        // Ready only once the command runs, as it notifies itself, and killed within seconds otherwise
        fs::write(
            unit_path,
            "[Service]\nType=notify\nTimeoutStartSec=5\nTimeoutStopSec=5\n\
             ExecStart=/bin/sh -c 'systemd-notify --ready && exec sleep infinity'\n",
        )
        .unwrap();
        daemon_reload();

        assert_service_command_succeeds(
            Command::new(shh_bin()).args([
                "service",
                "start-profile",
                instances[0],
                "--no-restart",
            ]),
            instances[0],
        );
        for instance in instances {
            assert_service_command_succeeds(
                Command::new("systemctl").args(["start", instance]),
                instance,
            );
        }
        // The other instances merge their profile data on stop, failing their unit if they cannot
        for instance in &instances[1..] {
            assert_service_command_succeeds(
                Command::new("systemctl").args(["stop", instance]),
                instance,
            );
            assert!(
                !Command::new("systemctl")
                    .args(["is-failed", "--quiet", instance])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        finish_profile_without_restart(instances[0]);

        fs::remove_file(unit_path).unwrap();
        daemon_reload();
    }

    #[test]
    fn start_profile_running_instances() {
        // Instances running before profiling stop with no profile data but their stop command's, their unit never
        // failing
        let instances = ["shh-running-test@a", "shh-running-test@b"];
        let unit_path = "/run/systemd/system/shh-running-test@.service";
        let failure_marker_name = "shh-running-test-failed";
        let failure_marker_path = format!("/run/systemd/system/{failure_marker_name}.service");
        fs::write(
            &failure_marker_path,
            "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n",
        )
        .unwrap();
        // Ready only once the command runs, as it notifies itself
        fs::write(
            unit_path,
            format!(
                "[Unit]\nOnFailure={failure_marker_name}.service\n\
                 [Service]\nType=notify\n\
                 ExecStart=/bin/sh -c 'systemd-notify --ready && exec sleep infinity'\n\
                 ExecStop=/bin/true\n"
            ),
        )
        .unwrap();
        daemon_reload();
        for instance in instances {
            assert_service_command_succeeds(
                Command::new("systemctl").args(["start", instance]),
                instance,
            );
        }

        assert_service_command_succeeds(
            Command::new(shh_bin()).args(["service", "start-profile", instances[0]]),
            instances[0],
        );
        wait_active(instances[0]);
        // The other instance stops under the profiling config
        assert_service_command_succeeds(
            Command::new("systemctl").args(["stop", instances[1]]),
            instances[1],
        );
        finish_profile_without_restart(instances[0]);
        assert!(
            !Command::new("systemctl")
                .args(["is-active", "--quiet", failure_marker_name])
                .status()
                .unwrap()
                .success()
        );

        fs::remove_file(unit_path).unwrap();
        fs::remove_file(&failure_marker_path).unwrap();
        daemon_reload();
    }

    #[test]
    fn profile_fragment_unsandboxed_commands() {
        // Every command is wrapped with its prefixes and its own profile, and the merge is told which ones the service
        // manager runs without sandboxing
        let service_name = "shh-privileged-test";
        let unit_path = format!("/run/systemd/system/{service_name}.service");
        let profiling_fragment_dir = format!("/run/systemd/system/{service_name}.service.d");
        // `PermissionsStartOnly=` runs the unprefixed control commands without sandboxing
        for (permissions_start_only, marker) in [("yes", "+"), ("no", "")] {
            fs::write(
                &unit_path,
                format!(
                    "[Service]\nType=oneshot\nPermissionsStartOnly={permissions_start_only}\nExecStartPre=/bin/true\n\
                     ExecStart=!/bin/true ; -@+/bin/echo label x ; +/bin/true ; !!/bin/echo y\n\
                     ExecStartPost=/bin/true\n"
                ),
            )
            .unwrap();
            daemon_reload();
            Command::new(shh_bin())
                .args(["service", "start-profile", service_name, "--no-restart"])
                .assert()
                .success()
                .stderr(predicate::str::contains(RELOAD_WARNING).not());

            let fragment =
                fs::read_to_string(format!("{profiling_fragment_dir}/zz_shh-profile.conf"))
                    .unwrap();
            let profile_data_dir = fragment
                .lines()
                .find_map(|l| l.strip_prefix("RuntimeDirectory="))
                .unwrap();
            let fragment = fragment
                .replace(profile_data_dir, "DIR")
                .replace(&shh_bin(), "SHH");
            let args = "-i system -m standard --merge-paths-threshold 5";
            let run_args = format!("{args} --drop-caps dac_read_search,sys_ptrace");
            assert_eq!(
                fragment
                    .lines()
                    .filter(|l| l.starts_with("Exec"))
                    .collect::<Vec<_>>(),
                [
                    "ExecStartPre=".to_owned(),
                    format!("ExecStartPre=SHH run {run_args} -p %t/DIR/001 -- /bin/true"),
                    "ExecStart=".to_owned(),
                    format!("ExecStart=!SHH run {run_args} -p %t/DIR/002 -- /bin/true"),
                    format!(
                        "ExecStart=-+SHH run {run_args} -p %t/DIR/003 --argv0 -- /bin/echo label x"
                    ),
                    format!("ExecStart=+SHH run {run_args} -p %t/DIR/004 -- /bin/true"),
                    format!("ExecStart=!!SHH run {run_args} -p %t/DIR/005 -- /bin/echo y"),
                    "ExecStartPost=".to_owned(),
                    format!("ExecStartPost=SHH run {run_args} -p %t/DIR/006 -- /bin/true"),
                    format!(
                        "ExecStopPost=SHH merge-profile-data {args} {marker}%t/DIR/001 %t/DIR/002 +%t/DIR/003 \
                         +%t/DIR/004 %t/DIR/005 {marker}%t/DIR/006"
                    ),
                ]
            );

            fs::remove_dir_all(&profiling_fragment_dir).unwrap();
        }
        fs::remove_file(&unit_path).unwrap();
        daemon_reload();
    }

    #[test]
    fn profile_unsandboxed_commands() {
        // A `+` command opening a device and reading the file the main command creates in /tmp runs as without
        // profiling, while profiled and hardened
        let service_name = "shh-unsandboxed-test";
        let unit_path = format!("/run/systemd/system/{service_name}.service");
        let file = format!("/tmp/{service_name}");
        fs::write(
            &unit_path,
            format!(
                "[Service]\nType=oneshot\nRemainAfterExit=yes\n\
                 ExecStart=/bin/sh -c 'echo x > {file}'\n\
                 ExecStartPost=+/bin/sh -c ': < /dev/kmsg && cat {file}'\n"
            ),
        )
        .unwrap();
        daemon_reload();

        harden_service(service_name, || fs::remove_file(&file).unwrap(), &[vec![]]);

        assert_service_command_succeeds(
            Command::new("systemctl").args(["stop", service_name]),
            service_name,
        );
        // Written again by the restart of `service reset`
        fs::remove_file(&file).unwrap();
        fs::remove_file(&unit_path).unwrap();
        daemon_reload();
    }

    #[test]
    fn profile_stop_commands() {
        // Reload and stop commands, and the handler of a signal sent by a reload command, each writing a state file in
        // its own directory, run as without profiling, once hardened, in a unit whose syscall filter denies the calls
        // relaying the signal
        let service_name = "shh-stop-test";
        let unit_path = format!("/run/systemd/system/{service_name}.service");
        let dir = format!("/var/lib/{service_name}");
        let file_paths = ["signal", "reload", "stop", "stop_post"].map(|name| {
            fs::create_dir_all(format!("{dir}/{name}")).unwrap();
            format!("{dir}/{name}/state")
        });
        fs::write(
            &unit_path,
            format!(
                "[Service]\nType=notify\nNotifyAccess=all\nSystemCallFilter=~signalfd4 waitid\n\
                 ExecStart=/bin/sh -c 'trap \"echo x > {dir}/signal/state\" HUP; systemd-notify --ready; \
                 while true; do sleep 0.1; done'\n\
                 ExecReload=/bin/sh -c 'echo x > {dir}/reload/state'\n\
                 ExecReload=/bin/kill -HUP $MAINPID\n\
                 ExecStop=/bin/sh -c 'echo x > {dir}/stop/state'\n\
                 ExecStopPost=/bin/sh -c 'echo x > {dir}/stop_post/state'\n"
            ),
        )
        .unwrap();
        daemon_reload();
        let systemctl = |verb: &str| {
            assert_service_command_succeeds(
                Command::new("systemctl").args([verb, service_name]),
                service_name,
            );
        };

        systemctl("start");
        Command::new(shh_bin())
            .args(["service", "start-profile", service_name, "-w"])
            .env("RUST_LOG", "warn")
            .assert()
            .success()
            .stderr(predicate::str::contains(RELOAD_WARNING));
        wait_active(service_name);
        systemctl("reload");
        // The signal may be relayed after the reload commands have exited
        wait_written(service_name, &file_paths[0]);
        assert_service_command_succeeds(
            Command::new(shh_bin()).args(["service", "finish-profile", service_name, "-a"]),
            service_name,
        );
        wait_active(service_name);

        for path in &file_paths {
            fs::remove_file(path).unwrap();
        }
        systemctl("reload");
        wait_written(service_name, &file_paths[0]);
        systemctl("stop");
        let output = Command::new("systemctl")
            .args(["show", "-p", "Result", service_name])
            .output()
            .unwrap();
        assert_eq!(output.stdout, b"Result=success\n");
        for path in &file_paths {
            assert_eq!(fs::read_to_string(path).unwrap(), "x\n");
        }

        assert_service_command_succeeds(
            Command::new(shh_bin()).args(["service", "reset", service_name]),
            service_name,
        );
        fs::remove_file(&unit_path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        daemon_reload();
    }

    #[test]
    fn profile_forking_unit() {
        // The daemon of a forking unit is its main process, named by a PID file or guessed by the service manager, and
        // writes a state file when the reload command signals it, as without profiling, while profiled and hardened, in
        // a unit whose control group tree is read-only and whose syscall filter denies calls profiling makes
        let service_name = "shh-forking-test";
        let unit_path = format!("/run/systemd/system/{service_name}.service");
        let script_path = format!("/run/{service_name}.sh");
        let dir = format!("/var/lib/{service_name}");
        // In separate directories, for the hardened daemon to need its own write to be profiled
        let pid_path = format!("{dir}/startup/pid");
        let state_path = format!("{dir}/reload/state");
        for name in ["startup", "reload"] {
            fs::create_dir_all(format!("{dir}/{name}")).unwrap();
        }
        // Wait for a fresh PID file, written after the daemon installs its reload handler
        fs::write(
            &script_path,
            format!(
                "rm -f {pid_path}\n\
                 setsid sh -c 'trap \"echo x > {state_path}\" HUP; echo $$ > {pid_path}; \
                 while true; do sleep 0.1; done' </dev/null >/dev/null 2>&1 &\n\
                 until [ -s {pid_path} ]; do sleep 0.1; done\n"
            ),
        )
        .unwrap();
        let check_reload = || {
            let show = Command::new("systemctl")
                .args(["show", "-P", "MainPID", service_name])
                .output()
                .unwrap();
            assert_eq!(show.stdout, fs::read(&pid_path).unwrap());
            assert_service_command_succeeds(
                Command::new("systemctl").args(["reload", service_name]),
                service_name,
            );
            wait_written(service_name, &state_path);
            fs::remove_file(&state_path).unwrap();
        };

        for pid_file_line in [format!("PIDFile={pid_path}"), String::new()] {
            fs::write(
                &unit_path,
                format!(
                    "[Service]\nType=forking\n{pid_file_line}\nProtectControlGroups=yes\n\
                     SystemCallFilter=~flock mkdir mkdirat pipe2\n\
                     ExecStart=/bin/sh {script_path}\nExecReload=/bin/kill -HUP $MAINPID\n"
                ),
            )
            .unwrap();
            daemon_reload();

            harden_service(service_name, check_reload, &[vec!["-w"]]);

            assert_service_command_succeeds(
                Command::new("systemctl").args(["stop", service_name]),
                service_name,
            );
        }
        fs::remove_file(&unit_path).unwrap();
        fs::remove_file(&script_path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        daemon_reload();
    }

    #[test]
    fn profile_fragment_forking_sub_cgroup() {
        // Without a PID file, the processes profiling the start command move to a sub-control-group, and a unit not
        // delegating its control group does so while keeping its OOM policy
        let service_name = "shh-forking-fragment-test";
        let unit_path = format!("/run/systemd/system/{service_name}.service");
        let profiling_fragment_dir = format!("/run/systemd/system/{service_name}.service.d");
        for (service_config, moved, delegate_added) in [
            ("PIDFile=/run/test.pid", false, false),
            ("", true, true),
            ("OOMPolicy=kill", true, true),
            ("Delegate=pids", true, false),
        ] {
            fs::write(
                &unit_path,
                format!("[Service]\nType=forking\n{service_config}\nExecStart=/bin/true\n"),
            )
            .unwrap();
            daemon_reload();
            let show = Command::new("systemctl")
                .args(["show", "-p", "OOMPolicy", service_name])
                .output()
                .unwrap();
            let oom_policy_line = str::from_utf8(&show.stdout).unwrap().trim_end();
            Command::new(shh_bin())
                .args(["service", "start-profile", service_name, "--no-restart"])
                .assert()
                .success();

            let fragment =
                fs::read_to_string(format!("{profiling_fragment_dir}/zz_shh-profile.conf"))
                    .unwrap();
            assert_eq!(fragment.contains("\nExecStartPost=+"), moved);
            let delegate_lines: Vec<_> = fragment
                .lines()
                .filter(|l| l.starts_with("Delegate=") || l.starts_with("OOMPolicy="))
                .collect();
            assert_eq!(
                delegate_lines,
                if delegate_added {
                    vec!["Delegate=", oom_policy_line]
                } else {
                    vec![]
                }
            );
            fs::remove_dir_all(&profiling_fragment_dir).unwrap();
        }
        fs::remove_file(&unit_path).unwrap();
        daemon_reload();
    }

    #[test]
    fn profile_fragment_command_error() {
        // A refused command fails `start-profile` before the fragment is written
        let service_name = "shh-command-error-test";
        let unit_path = format!("/run/systemd/system/{service_name}.service");
        fs::write(
            &unit_path,
            "[Service]\nExecStart=/bin/true\nExecStartPost=/bin/true ; |echo after\n",
        )
        .unwrap();
        daemon_reload();
        Command::new(shh_bin())
            .args(["service", "start-profile", service_name, "--no-restart"])
            .assert()
            .failure()
            .stderr(
                predicate::str::contains("Failed to parse ExecStartPost=")
                    .and(predicate::str::contains("Invalid command \"|echo after\"")),
            );
        assert!(
            !fs::exists(format!(
                "/run/systemd/system/{service_name}.service.d/zz_shh-profile.conf"
            ))
            .unwrap()
        );

        fs::remove_file(&unit_path).unwrap();
        daemon_reload();
    }

    #[test]
    fn profile_command_prefixes() {
        // Prefixed commands, and commands separated by `;`, run as without profiling, while profiled and hardened
        let service_name = "shh-prefix-test";
        let unit_path = format!("/run/systemd/system/{service_name}.service");
        let dir = format!("/var/lib/{service_name}");
        let file_names = ["colon", "argv0", "second", "argv0_env"];
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            &unit_path,
            format!(
                "[Service]\nType=oneshot\nRemainAfterExit=yes\nEnvironment=ARGV0=name\n\
                 ExecStartPre=-/bin/false\n\
                 ExecStartPre=-/usr/bin/shh-prefix-test-missing\n\
                 ExecStartPre=:!/bin/sh -c 'echo \"$1\" > {dir}/colon' sh ${{UNSET}}\n\
                 ExecStart=@/bin/sh \"my sh\" -c 'echo \"$$0\" > {dir}/argv0' ; \
                 /bin/sh -c 'echo x > {dir}/second'\n\
                 ExecStartPost=@/bin/sh $ARGV0 -c 'echo \"$$0\" > {dir}/argv0_env'\n"
            ),
        )
        .unwrap();
        daemon_reload();
        let check_and_remove_files = || {
            assert_eq!(
                file_names.map(|name| fs::read_to_string(format!("{dir}/{name}")).unwrap()),
                ["${UNSET}\n", "my sh\n", "x\n", "name\n"]
            );
            for name in file_names {
                fs::remove_file(format!("{dir}/{name}")).unwrap();
            }
        };

        harden_service(service_name, check_and_remove_files, &[vec![]]);

        assert_service_command_succeeds(
            Command::new("systemctl").args(["stop", service_name]),
            service_name,
        );
        fs::remove_file(&unit_path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        daemon_reload();
    }
}
