//! End to end tests for the service hardening workflow

#[cfg(test)]
#[cfg(feature = "test-env-vm")]
mod tests {
    use std::{
        env, fs,
        os::unix::fs::symlink,
        process::Command,
        sync::LazyLock,
        thread,
        time::{Duration, Instant},
    };

    use assert_cmd::assert::{Assert, OutputAssertExt as _};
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

    /// Get the ID of the current run of a service
    fn invocation_id(service_name: &str) -> Vec<u8> {
        let output = Command::new("systemctl")
            .args(["show", "-P", "InvocationID", service_name])
            .output()
            .unwrap();
        assert!(output.status.success());
        output.stdout
    }

    /// Run a command acting on a service, printing the service logs if it fails
    fn assert_service_command_succeeds(command: &mut Command, service_name: &str) -> Assert {
        let output = command.output().unwrap();
        if !output.status.success() {
            service_log(service_name);
        }
        output.assert().success()
    }

    fn start_profile(service_name: &str, extra_args: &[&str]) {
        assert_service_command_succeeds(
            Command::new(shh_bin())
                .args(["service", "start-profile", service_name])
                .args(extra_args),
            service_name,
        );
    }

    fn assert_systemctl_succeeds(verb: &str, service_name: &str) {
        assert_service_command_succeeds(
            Command::new("systemctl").args([verb, service_name]),
            service_name,
        );
    }

    fn finish_profile_without_restart(service_name: &str) -> Assert {
        let args = ["service", "finish-profile", service_name, "--no-restart"];
        assert_service_command_succeeds(Command::new(shh_bin()).args(args), service_name)
    }

    fn daemon_reload() {
        Command::new("systemctl")
            .arg("daemon-reload")
            .assert()
            .success();
    }

    /// Write a runtime unit file and reload systemd's configuration
    fn install_unit(name: &str, contents: &str) -> String {
        let path = format!("/run/systemd/system/{name}.service");
        fs::write(&path, contents).unwrap();
        daemon_reload();
        path
    }

    /// Remove a unit file and reload systemd's configuration
    fn remove_unit(path: &str) {
        fs::remove_file(path).unwrap();
        daemon_reload();
    }

    /// Compute the fragment directory name for a service
    fn fragment_dir(service_name: &str) -> String {
        if let Some(base) = service_name.split_once('@').map(|(b, _)| b) {
            format!("{base}@.service.d")
        } else {
            format!("{service_name}.service.d")
        }
    }

    /// Get the directory of the instance profiles
    fn profiles_dir(service_name: &str) -> String {
        format!(
            "/run/systemd/system/{frag_dir}/zz_shh-profile.profiles",
            frag_dir = fragment_dir(service_name)
        )
    }

    /// Check the hardening workflow of a service or of template instances, and get the hardening fragment
    fn harden_service_once<F>(service_names: &[&str], checker: F, shh_opts: &[&str]) -> String
    where
        F: Fn(),
    {
        let service_name = service_names[0];
        let wait_all_active = || {
            for name in service_names {
                wait_active(name);
            }
        };
        let bin = shh_bin();
        let frag_dir = fragment_dir(service_name);
        let hardening_fragment_path = format!("/etc/systemd/system/{frag_dir}/zz_shh-harden.conf");
        let profiling_fragment_path = format!("/run/systemd/system/{frag_dir}/zz_shh-profile.conf");
        eprintln!("shh service option: {}", shh_opts.join(" "));

        // Start service
        for name in service_names {
            assert_systemctl_succeeds("start", name);
        }

        // Pre check
        checker();

        // Start profiling (restarts service with --no-block)
        start_profile(service_name, shh_opts);
        wait_all_active();
        eprintln!("{}", fs::read_to_string(&profiling_fragment_path).unwrap());

        // Profiling check
        checker();

        // Finish profiling with auto-apply (restarts service with --no-block)
        let profiled_runs: Vec<_> = service_names.iter().map(|n| invocation_id(n)).collect();
        let finish_profile = assert_service_command_succeeds(
            Command::new(&bin).args(["service", "finish-profile", service_name, "-a"]),
            service_name,
        );
        assert!(!fs::exists(&profiling_fragment_path).unwrap());
        let fragment = fs::read_to_string(&hardening_fragment_path).unwrap();
        eprintln!("{fragment}");
        let (_, opts) = fragment.split_once("\n[Service]\n").unwrap();
        finish_profile.stderr(predicate::str::contains(format!(
            "Resolved systemd options:\n{opts}"
        )));
        wait_all_active();
        for (name, profiled_run) in service_names.iter().zip(profiled_runs) {
            assert_ne!(invocation_id(name), profiled_run);
        }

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
        fragment
    }

    /// Check the hardening workflow with each set of options
    fn harden_service<F>(service_names: &[&str], checker: F, shh_opts_sets: &[Vec<&str>])
    where
        F: Fn(),
    {
        for shh_opts in shh_opts_sets {
            harden_service_once(service_names, &checker, shh_opts);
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
        harden_service(&["caddy"], checker, &ALL_SHH_RUN_OPTS);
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
        // Two instances, each serving its own document root on its own port
        let instances = [("shhtest", 8888_u16), ("shhtest2", 8889_u16)];
        for (instance, port) in instances {
            setup_weborf_instance(instance, port);
        }

        let checker = || {
            for (_, port) in instances {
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
            }
        };

        let service_names = instances.map(|(instance, _)| format!("weborf@{instance}"));
        harden_service(
            &service_names.each_ref().map(String::as_str),
            checker,
            &ALL_SHH_RUN_OPTS,
        );

        for (instance, _) in instances {
            assert_systemctl_succeeds("stop", &format!("weborf@{instance}"));
            teardown_weborf_instance(instance);
        }
    }

    #[test]
    fn harden_template_instances() {
        // Template instances access different files, and each its own temporary file of the same name: they work before
        // profiling, while profiled together, then with the options of their merged profiles
        // The first one is known by an alias of the template
        let service_names = ["shh-instances-alias-test@a", "shh-instances-test@b"];
        let alias_path = "/run/systemd/system/shh-instances-alias-test@.service";
        symlink("shh-instances-test@.service", alias_path).unwrap();
        let state_dir = "/var/lib/shh-instances-test";
        let home_file = "/home/shh-instances-test";
        fs::create_dir_all(state_dir).unwrap();
        fs::write(home_file, "x\n").unwrap();
        // Ready only once the command has made its accesses, as it notifies itself, and failed if one is denied
        let unit_path = install_unit(
            "shh-instances-test@",
            &format!(
                "[Service]\nType=notify\nNotifyAccess=all\nPrivateTmp=yes\n\
                 ExecStart=/bin/sh -ec 'case %i in a) echo x > {state_dir}/state;; b) cat {home_file};; esac; \
                 echo %i > /tmp/name; grep -q -x %i /tmp/name; systemd-notify --ready; exec sleep infinity'\n"
            ),
        );

        for (shh_opts, expected_options) in [
            (
                vec![],
                ["ProtectSystem=full", "ProtectHome=read-only"].as_slice(),
            ),
            (vec!["-w"], &["ReadOnlyPaths=-/"]),
        ] {
            let fragment = harden_service_once(&service_names, || (), &shh_opts);
            for option in expected_options {
                assert!(fragment.lines().any(|l| l == *option));
            }
            // Each instance alone is compatible with it
            assert!(!fragment.contains("\nPrivateTmp="));
        }

        for name in service_names {
            assert_systemctl_succeeds("stop", name);
        }
        fs::remove_dir_all(state_dir).unwrap();
        fs::remove_file(home_file).unwrap();
        fs::remove_file(alias_path).unwrap();
        remove_unit(&unit_path);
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
            start_profile(service_name, &["--no-restart"]);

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
        // The unit's main process exits on stop before `shh run`, still tracing a child outside the unit, and the unit's
        // syscall filter denies listing its control groups
        const NOTIFY_MAIN_PID_SCRIPT: &str = include_str!("notify_main_pid.sh");
        let service_name = "shh-notify-test";
        let script_path = "/run/shh-notify-main-pid.sh";
        fs::write(script_path, NOTIFY_MAIN_PID_SCRIPT).unwrap();
        let unit_path = install_unit(
            service_name,
            &format!(
                "[Service]\nType=notify\nSystemCallFilter=~getdents64\nTimeoutStopSec=10\n\
                 ExecStart=/bin/sh {script_path}\n"
            ),
        );

        start_profile(service_name, &[]);
        wait_active(service_name);
        assert_systemctl_succeeds("stop", service_name);
        finish_profile_without_restart(service_name);

        fs::remove_file(script_path).unwrap();
        remove_unit(&unit_path);
    }

    #[test]
    fn finish_profile_stop_timeout() {
        // The command reads a file on the stop signal, and is killed at the stop timeout of its unit
        let service_name = "shh-stop-timeout-test";
        let ready_path = format!("/tmp/{service_name}");
        let home_file = "/home/shh-stop-timeout-test";
        fs::write(home_file, "").unwrap();
        let unit_path = install_unit(
            service_name,
            &format!(
                "[Service]\nTimeoutStopSec=1\nExecStart=/bin/sh -c 'trap \"cat {home_file}\" TERM; \
                 echo x > {ready_path}; while true; do sleep 0.1; done'\n"
            ),
        );

        start_profile(service_name, &[]);
        wait_written(service_name, &ready_path);
        finish_profile_without_restart(service_name)
            .stderr(predicate::str::contains("ProtectHome=read-only"));

        fs::remove_file(home_file).unwrap();
        fs::remove_file(&ready_path).unwrap();
        remove_unit(&unit_path);
    }

    #[test]
    fn profile_template_instances() {
        // Instances of a profiled template run at once, each with its own profile data, named with escapes
        let instances = [
            "shh-template-test@a",
            r"shh-template-test@b\x2dc",
            r"shh-template-test@d\x2fe",
        ];
        // Ready only once the command runs, as it notifies itself, and killed within seconds otherwise
        let unit_path = install_unit(
            "shh-template-test@",
            "[Service]\nType=notify\nTimeoutStartSec=5\nTimeoutStopSec=5\n\
             ExecStart=/bin/sh -c 'systemd-notify --ready && exec sleep infinity'\n",
        );

        start_profile(instances[0], &["--no-restart"]);
        let profiles_dir = profiles_dir(instances[0]);
        for instance in instances {
            assert_systemctl_succeeds("start", instance);
        }
        // The other instances merge their profile data on stop, failing their unit if they cannot
        for instance in &instances[1..] {
            assert_systemctl_succeeds("stop", instance);
            assert!(
                !Command::new("systemctl")
                    .args(["is-failed", "--quiet", instance])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let count_profiles = || fs::read_dir(&profiles_dir).unwrap().count();
        assert_eq!(count_profiles(), 2);
        // A new run removes the previous run's profile
        assert_systemctl_succeeds("start", instances[1]);
        assert_eq!(count_profiles(), 1);
        assert_systemctl_succeeds("stop", instances[1]);
        finish_profile_without_restart(instances[0]);
        assert!(!fs::exists(&profiles_dir).unwrap());

        remove_unit(&unit_path);
    }

    #[test]
    fn start_profile_running_instances() {
        // Instances running before profiling stop with no profile data but their stop command's, their unit never
        // failing, and finishing is refused until they restart
        let instances = ["shh-running-test@a", r"shh-running-test@b\x2dc"];
        let stop_path = "/run/shh-running-test-stop";
        let failure_marker_name = "shh-running-test-failed";
        let failure_marker_path = format!("/run/systemd/system/{failure_marker_name}.service");
        fs::write(
            &failure_marker_path,
            "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n",
        )
        .unwrap();
        // Ready only once the command runs, as it notifies itself
        let unit_path = install_unit(
            "shh-running-test@",
            &format!(
                "[Unit]\nOnFailure={failure_marker_name}.service\n\
                 [Service]\nType=notify\nTimeoutStopSec=60\n\
                 ExecStart=/bin/sh -c 'systemd-notify --ready && exec sleep infinity'\n\
                 ExecStop=/bin/sh -c 'test %i = a || until test -e {stop_path}; do sleep 0.1; done'\n"
            ),
        );
        for instance in instances {
            assert_systemctl_succeeds("start", instance);
        }

        start_profile(instances[0], &[]);
        wait_active(instances[0]);
        let profiled_run = invocation_id(instances[0]);
        Command::new(shh_bin())
            .args(["service", "finish-profile", instances[0], "--no-restart"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(format!(
                "{}.service is still restarting",
                instances[1]
            )));
        fs::write(stop_path, "").unwrap();
        for instance in instances {
            wait_active(instance);
        }
        assert_eq!(invocation_id(instances[0]), profiled_run);
        finish_profile_without_restart(instances[0]);
        assert!(
            !Command::new("systemctl")
                .args(["is-active", "--quiet", failure_marker_name])
                .status()
                .unwrap()
                .success()
        );

        fs::remove_file(stop_path).unwrap();
        fs::remove_file(&failure_marker_path).unwrap();
        remove_unit(&unit_path);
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
                .replace(
                    &format!("/proc/1/root{}", profiles_dir(service_name)),
                    "PROFILES_DIR",
                )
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
                    "ExecStartPre=+/usr/bin/env rm -f \"PROFILES_DIR/%n\"".to_owned(),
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
                        "ExecStopPost=SHH merge-profile-data {args} -o %t/DIR/profile {marker}%t/DIR/001 \
                         %t/DIR/002 +%t/DIR/003 +%t/DIR/004 %t/DIR/005 {marker}%t/DIR/006"
                    ),
                    "ExecStopPost=-+/usr/bin/env mv %t/DIR/profile \"PROFILES_DIR/%n\"".to_owned(),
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
        let file = format!("/tmp/{service_name}");
        let unit_path = install_unit(
            service_name,
            &format!(
                "[Service]\nType=oneshot\nRemainAfterExit=yes\n\
                 ExecStart=/bin/sh -c 'echo x > {file}'\n\
                 ExecStartPost=+/bin/sh -c ': < /dev/kmsg && cat {file}'\n"
            ),
        );

        harden_service(
            &[service_name],
            || fs::remove_file(&file).unwrap(),
            &[vec![]],
        );

        assert_systemctl_succeeds("stop", service_name);
        // Written again by the restart of `service reset`
        fs::remove_file(&file).unwrap();
        remove_unit(&unit_path);
    }

    #[test]
    fn profile_stop_commands() {
        // Reload and stop commands, and a signal handler, under a syscall filter denying calls profiling makes
        let service_name = "shh-stop-test";
        let dir = format!("/var/lib/{service_name}");
        let file_paths = ["signal", "reload", "stop", "stop_post"].map(|name| {
            fs::create_dir_all(format!("{dir}/{name}")).unwrap();
            format!("{dir}/{name}/state")
        });
        let unit_path = install_unit(
            service_name,
            &format!(
                "[Service]\nType=notify\nNotifyAccess=all\n\
                 SystemCallFilter=~readlink readlinkat signalfd4 unlink unlinkat waitid\n\
                 ExecStart=/bin/sh -c 'trap \"echo x > {dir}/signal/state\" HUP; systemd-notify --ready; \
                 while true; do sleep 0.1; done'\n\
                 ExecReload=/bin/sh -c 'echo x > {dir}/reload/state'\n\
                 ExecReload=/bin/kill -HUP $MAINPID\n\
                 ExecStop=/bin/sh -c 'echo x > {dir}/stop/state'\n\
                 ExecStopPost=/bin/sh -c 'echo x > {dir}/stop_post/state'\n"
            ),
        );
        assert_systemctl_succeeds("start", service_name);
        Command::new(shh_bin())
            .args(["service", "start-profile", service_name, "-w"])
            .env("RUST_LOG", "warn")
            .assert()
            .success()
            .stderr(predicate::str::contains(RELOAD_WARNING));
        wait_active(service_name);
        assert_systemctl_succeeds("reload", service_name);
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
        assert_systemctl_succeeds("reload", service_name);
        wait_written(service_name, &file_paths[0]);
        assert_systemctl_succeeds("stop", service_name);
        Command::new("systemctl")
            .args(["show", "-p", "Result", service_name])
            .assert()
            .success()
            .stdout("Result=success\n");
        for path in &file_paths {
            assert_eq!(fs::read_to_string(path).unwrap(), "x\n");
        }

        assert_service_command_succeeds(
            Command::new(shh_bin()).args(["service", "reset", service_name]),
            service_name,
        );
        fs::remove_dir_all(&dir).unwrap();
        remove_unit(&unit_path);
    }

    #[test]
    fn profile_exec_condition() {
        // The condition reads a file its unit does not otherwise access, and skips the start once the file is removed,
        // while profiled too
        let service_name = "shh-condition-test";
        let dir = format!("/var/tmp/{service_name}");
        let flag_path = format!("{dir}/flag");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&flag_path, "").unwrap();
        // Ready only once the command runs, as it notifies itself
        let unit_path = install_unit(
            service_name,
            &format!(
                "[Service]\nType=notify\nNotifyAccess=all\nExecCondition=/usr/bin/test -e {flag_path}\n\
                 ExecStart=/bin/sh -c 'systemd-notify --ready && exec sleep infinity'\n"
            ),
        );

        harden_service(&[service_name], || (), &[vec![]]);

        assert_systemctl_succeeds("stop", service_name);
        fs::remove_dir_all(&dir).unwrap();
        start_profile(service_name, &["--no-restart"]);
        daemon_reload();
        // A unit another one references stays loaded once skipped, with the result of its start
        let holder_name = format!("{service_name}-holder");
        Command::new("systemd-run")
            .args(["-q", "--unit", &holder_name, "-p"])
            .arg(format!("After={service_name}.service"))
            .args(["sleep", "infinity"])
            .assert()
            .success();
        assert_systemctl_succeeds("start", service_name);
        Command::new("systemctl")
            .args(["show", "-p", "ActiveState", "-p", "ConditionResult"])
            .arg(service_name)
            .assert()
            .success()
            .stdout("ActiveState=inactive\nConditionResult=no\n");
        Command::new(shh_bin())
            .args(["service", "finish-profile", service_name, "--no-restart"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(format!(
                "Missing profile \"{}/{service_name}.service\"",
                profiles_dir(service_name)
            )));

        assert_systemctl_succeeds("stop", &holder_name);
        assert_service_command_succeeds(
            Command::new(shh_bin()).args(["service", "reset", service_name]),
            service_name,
        );
        remove_unit(&unit_path);
    }

    #[test]
    fn profile_failing_commands() {
        // Failing commands act on a profiled unit as without profiling, but for `ExecStopPost=` ones, and a main command
        // dying of the stop signal is a clean exit under a syscall filter denying a call profiling makes for it
        let service_name = "shh-failing-test";
        let dir = format!("/var/lib/{service_name}");
        let [fail_start_path, reloaded_path] =
            ["fail_start", "reloaded"].map(|name| format!("{dir}/{name}"));
        fs::create_dir_all(&dir).unwrap();
        // Ready only once the command runs, as it notifies itself
        let unit_path = install_unit(
            service_name,
            &format!(
                "[Service]\nType=notify\nNotifyAccess=all\nSystemCallFilter=~tgkill\n\
                 ExecStartPre=/bin/sh -c '! [ -e {fail_start_path} ]'\n\
                 ExecStart=/bin/sh -c 'systemd-notify --ready && exec sleep infinity'\n\
                 ExecReload=/bin/sh -c 'ls /home; exit 1'\nExecReload=/bin/sh -c 'echo x > {reloaded_path}'\n\
                 ExecStopPost=/bin/false\n"
            ),
        );
        let assert_systemctl_fails = |verb: &str| {
            Command::new("systemctl")
                .args([verb, service_name])
                .assert()
                .failure();
        };

        start_profile(service_name, &[]);
        wait_active(service_name);
        assert_systemctl_fails("reload");
        assert!(!fs::exists(&reloaded_path).unwrap());
        assert_systemctl_succeeds("stop", service_name);
        Command::new("systemctl")
            .args(["show", "-p", "Result", service_name])
            .assert()
            .success()
            .stdout("Result=success\n");
        finish_profile_without_restart(service_name)
            .stderr(predicate::str::contains("ProtectHome=read-only"));

        fs::write(&fail_start_path, "").unwrap();
        start_profile(service_name, &["--no-restart"]);
        daemon_reload();
        assert_systemctl_fails("start");
        Command::new(shh_bin())
            .args(["service", "finish-profile", service_name, "--no-restart"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(format!(
                "{service_name}.service failed while profiled"
            )));

        assert_service_command_succeeds(
            Command::new(shh_bin()).args(["service", "reset", service_name]),
            service_name,
        );
        fs::remove_dir_all(&dir).unwrap();
        remove_unit(&unit_path);
        assert_systemctl_succeeds("reset-failed", service_name);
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
            assert_systemctl_succeeds("reload", service_name);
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

            harden_service(&[service_name], check_reload, &[vec!["-w"]]);

            assert_systemctl_succeeds("stop", service_name);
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
            start_profile(service_name, &["--no-restart"]);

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
        let unit_path = install_unit(
            service_name,
            "[Service]\nExecStart=/bin/true\nExecStartPost=/bin/true ; |echo after\n",
        );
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

        remove_unit(&unit_path);
    }

    #[test]
    fn profile_command_prefixes() {
        // Prefixed commands, and commands separated by `;`, run as without profiling, while profiled and hardened
        let service_name = "shh-prefix-test";
        let dir = format!("/var/lib/{service_name}");
        let file_names = ["colon", "argv0", "second", "argv0_env"];
        fs::create_dir_all(&dir).unwrap();
        let unit_path = install_unit(
            service_name,
            &format!(
                "[Service]\nType=oneshot\nRemainAfterExit=yes\nEnvironment=ARGV0=name\n\
                 ExecStartPre=-/bin/false\n\
                 ExecStartPre=-/usr/bin/shh-prefix-test-missing\n\
                 ExecStartPre=:!/bin/sh -c 'echo \"$1\" > {dir}/colon' sh ${{UNSET}}\n\
                 ExecStart=@/bin/sh \"my sh\" -c 'echo \"$$0\" > {dir}/argv0' ; \
                 /bin/sh -c 'echo x > {dir}/second'\n\
                 ExecStartPost=@/bin/sh $ARGV0 -c 'echo \"$$0\" > {dir}/argv0_env'\n"
            ),
        );
        let check_and_remove_files = || {
            assert_eq!(
                file_names.map(|name| fs::read_to_string(format!("{dir}/{name}")).unwrap()),
                ["${UNSET}\n", "my sh\n", "x\n", "name\n"]
            );
            for name in file_names {
                fs::remove_file(format!("{dir}/{name}")).unwrap();
            }
        };

        harden_service(&[service_name], check_and_remove_files, &[vec![]]);

        assert_systemctl_succeeds("stop", service_name);
        fs::remove_dir_all(&dir).unwrap();
        remove_unit(&unit_path);
    }

    #[test]
    fn profile_journal_settings() {
        // The unit filters and redirects its journal
        let service_name = "shh-journal-settings-test";
        let namespace = "shh-test";
        let unit_path = install_unit(
            service_name,
            &format!(
                "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\nLogLevelMax=notice\n\
                 LogRateLimitIntervalSec=30\nLogRateLimitBurst=5\nLogFilterPatterns=^myapp\nLogNamespace={namespace}\n"
            ),
        );

        start_profile(service_name, &[]);
        wait_active(service_name);
        finish_profile_without_restart(service_name);

        remove_unit(&unit_path);
        Command::new("systemctl")
            .arg("stop")
            .args(["", "-varlink"].map(|kind| format!("systemd-journald{kind}@{namespace}.socket")))
            .arg(format!("systemd-journald@{namespace}.service"))
            .assert()
            .success();
    }

    #[test]
    fn profile_unit_outputs() {
        // The command writes to its outputs directly and by path
        let service_name = "shh-outputs-test";
        let dir = tempfile::tempdir().unwrap();
        let [stdout_path, stderr_path, ready_path] = ["stdout", "stderr", "ready"]
            .map(|name| dir.path().join(name).to_str().unwrap().to_owned());
        let unit_path = install_unit(
            service_name,
            &format!(
                "[Service]\nStandardOutput=append:{stdout_path}\nStandardError=append:{stderr_path}\n\
                 ExecStart=/bin/sh -c 'echo out; echo out-path >> /dev/stdout; echo err >&2; \
                 echo err-path >> /dev/stderr; echo x > {ready_path}; exec sleep infinity'\n"
            ),
        );

        start_profile(service_name, &[]);
        wait_written(service_name, &ready_path);
        finish_profile_without_restart(service_name);
        assert_eq!(fs::read_to_string(&stdout_path).unwrap(), "out\nout-path\n");
        // Also has the messages of the profiling commands, possibly in between
        let stderr = fs::read_to_string(&stderr_path).unwrap();
        assert!(stderr.contains("err\n"));
        assert!(stderr.contains("err-path\n"));

        remove_unit(&unit_path);
    }

    #[test]
    fn profile_service_directories() {
        // The command sees its own cache directory only, and its settings do not break the profiling
        let service_name = "shh-directories-test";
        let unit_path = format!("/run/systemd/system/{service_name}.service");
        let ready_path = format!("/tmp/{service_name}");
        for (setting, expected) in [
            (
                "CacheDirectory=shh-cache-test",
                "/var/cache/shh-cache-test\n",
            ),
            ("InaccessiblePaths=/var/cache", "unset\n"),
            ("TemporaryFileSystem=/run", "unset\n"),
            (
                "ExecSearchPath=/nonexistent\nEnvironment=PATH=/usr/bin",
                "unset\n",
            ),
        ] {
            fs::write(
                &unit_path,
                format!(
                    "[Service]\n{setting}\nExecStart=/bin/sh -c \
                     'echo $${{CACHE_DIRECTORY-unset}} > {ready_path}; exec sleep infinity'\n"
                ),
            )
            .unwrap();
            daemon_reload();
            start_profile(service_name, &[]);
            wait_written(service_name, &ready_path);
            finish_profile_without_restart(service_name);
            assert_eq!(fs::read_to_string(&ready_path).unwrap(), expected);
            fs::remove_file(&ready_path).unwrap();
        }

        fs::remove_dir("/var/cache/shh-cache-test").unwrap();
        remove_unit(&unit_path);
    }

    #[test]
    fn profile_runtime_directory_variable() {
        // The command gets only the runtime directories of its unit, in its environment and in its expanded arguments
        let service_name = "shh-runtime-directory-test";
        let unit_path = format!("/run/systemd/system/{service_name}.service");
        let ready_path = format!("/tmp/{service_name}");
        for (settings, expected) in [
            ("", "unset [] 0\n"),
            (
                "RuntimeDirectory=shh-rd-test/b shh-rd-test-c:shh-rd-link\nRuntimeDirectory=shh-rd-test",
                "/run/shh-rd-test:/run/shh-rd-test/b:/run/shh-rd-test-c \
                 [/run/shh-rd-test:/run/shh-rd-test/b:/run/shh-rd-test-c] 1\n",
            ),
            (
                "RuntimeDirectory=shh-rd-test\nEnvironment=A=1 \"RUNTIME_DIRECTORY=/own\"",
                "/own [/own] 1\n",
            ),
        ] {
            fs::write(
                &unit_path,
                format!(
                    "[Service]\n{settings}\nExecStart=/bin/sh -c \
                     'echo \"$${{RUNTIME_DIRECTORY-unset}} [$$1] $$(($$# - 1))\" > {ready_path}; exec sleep infinity' \
                     sh ${{RUNTIME_DIRECTORY}} $RUNTIME_DIRECTORY\n"
                ),
            )
            .unwrap();
            daemon_reload();
            start_profile(service_name, &[]);
            wait_written(service_name, &ready_path);
            finish_profile_without_restart(service_name);
            assert_eq!(fs::read_to_string(&ready_path).unwrap(), expected);
            fs::remove_file(&ready_path).unwrap();
        }

        remove_unit(&unit_path);
    }

    #[test]
    fn profile_exited_unit() {
        // The unit is known by an alias, and its command exits before finish-profile
        let service_name = "shh-exited-alias-test";
        let alias_path = format!("/run/systemd/system/{service_name}.service");
        symlink("shh-exited-test.service", &alias_path).unwrap();
        let unit_path = install_unit(
            "shh-exited-test",
            "[Service]\nType=oneshot\nExecStart=/bin/true\n",
        );

        start_profile(service_name, &["--no-restart"]);
        daemon_reload();
        // Returns once the command has exited
        assert_systemctl_succeeds("start", service_name);
        finish_profile_without_restart(service_name);

        fs::remove_file(&alias_path).unwrap();
        remove_unit(&unit_path);
    }

    #[test]
    fn finish_profile_failed_unit() {
        // The failure is reported, and reset cleans up
        let service_name = "shh-failed-test";
        let unit_path = install_unit(service_name, "[Service]\nExecStart=/nonexistent/program\n");

        start_profile(service_name, &[]);
        let profiles_dir = profiles_dir(service_name);
        wait_service(service_name, "fail", || {
            Command::new("systemctl")
                .args(["is-failed", "--quiet", service_name])
                .status()
                .unwrap()
                .success()
        });
        Command::new(shh_bin())
            .args(["service", "finish-profile", service_name, "--no-restart"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(format!(
                "{service_name}.service failed while profiled"
            )));
        assert!(fs::exists(&profiles_dir).unwrap());
        assert_service_command_succeeds(
            Command::new(shh_bin()).args(["service", "reset", service_name]),
            service_name,
        );
        assert!(!fs::exists(&profiles_dir).unwrap());

        remove_unit(&unit_path);
        assert_systemctl_succeeds("reset-failed", service_name);
    }

    #[test]
    fn finish_profile_retry() {
        // A failed finish-profile can be run again, and includes the profile of an instance stopped before it
        let [service_name, other_instance] = ["shh-retry-test@a", "shh-retry-test@b"];
        let unit_path = install_unit(
            "shh-retry-test@",
            "[Service]\nType=oneshot\nRemainAfterExit=yes\nRuntimeDirectory=app-shh-profile-data_backup\n\
             ExecStart=/bin/sh -c 'test %i = a || ls /root'\n",
        );
        let assert_finish_profile_fails = |error: &str| {
            Command::new(shh_bin())
                .args([
                    "service",
                    "finish-profile",
                    service_name,
                    "-a",
                    "--no-restart",
                ])
                .assert()
                .failure()
                .stderr(predicate::str::contains(error));
        };

        for name in [service_name, other_instance] {
            assert_systemctl_succeeds("start", name);
        }
        assert_finish_profile_fails(
            "The service has no profiling config, or systemd has not loaded it",
        );
        assert_service_command_succeeds(
            Command::new("systemctl").args(["is-active", "--quiet", service_name]),
            service_name,
        );

        start_profile(service_name, &["--no-restart"]);
        daemon_reload();
        assert_systemctl_succeeds("restart", service_name);
        assert_finish_profile_fails(&format!(
            "Missing profile \"{}/{other_instance}.service\"",
            profiles_dir(service_name)
        ));
        for name in [service_name, other_instance] {
            assert_systemctl_succeeds("start", name);
            assert_systemctl_succeeds("stop", name);
        }
        fs::write(
            format!("{}/{service_name}.service", profiles_dir(service_name)),
            "ProtectSystem=strict\n",
        )
        .unwrap();
        assert_finish_profile_fails("Failed to deserialize profile");
        assert!(
            !fs::exists(format!(
                "/etc/systemd/system/{}/zz_shh-harden.conf",
                fragment_dir(service_name)
            ))
            .unwrap()
        );
        assert_systemctl_succeeds("start", service_name);
        finish_profile_without_restart(service_name)
            .stderr(predicate::str::contains("ProtectHome=read-only"));

        remove_unit(&unit_path);
    }

    #[test]
    fn start_profile_instance_with_other_commands() {
        // A running instance whose own configuration changes its commands is refused, until stopped
        let instances = ["shh-commands-test@a", "shh-commands-test@b"];
        let unit_path = install_unit(
            "shh-commands-test@",
            "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n",
        );
        let dropin_dir = "/run/systemd/system/shh-commands-test@b.service.d";
        fs::create_dir(dropin_dir).unwrap();
        fs::write(
            format!("{dropin_dir}/commands.conf"),
            "[Service]\nExecStart=\nExecStart=/bin/echo\n",
        )
        .unwrap();
        daemon_reload();
        for instance in instances {
            assert_systemctl_succeeds("start", instance);
        }

        Command::new(shh_bin())
            .args(["service", "start-profile", instances[0]])
            .assert()
            .failure()
            .stderr(predicate::str::contains(format!(
                "{}.service is running with other commands",
                instances[1]
            )));
        assert_systemctl_succeeds("stop", instances[1]);
        start_profile(instances[0], &[]);
        wait_active(instances[0]);
        finish_profile_without_restart(instances[0]);

        fs::remove_dir_all(dropin_dir).unwrap();
        remove_unit(&unit_path);
    }

    #[test]
    fn finish_profile_stopping_instance() {
        // Finishing waits for the profile of a stopping instance, the only one to read a file below `/home`
        let instances = ["shh-stopping-test@a", "shh-stopping-test@b"];
        let home_file = "/home/shh-stopping-test";
        fs::write(home_file, "x\n").unwrap();
        let a_profile = format!("{}/{}.service", profiles_dir(instances[0]), instances[0]);
        let unit_path = install_unit(
            "shh-stopping-test@",
            &format!(
                "[Service]\nType=oneshot\nRemainAfterExit=yes\n\
                 ExecStart=/bin/sh -c 'test %i = a || cat {home_file}'\n\
                 ExecStop=/bin/sh -c 'test %i = a || until test -e {a_profile}; do sleep 0.1; done'\n"
            ),
        );
        start_profile(instances[0], &["--no-restart"]);
        daemon_reload();
        for instance in instances {
            assert_systemctl_succeeds("start", instance);
        }

        Command::new("systemctl")
            .args(["stop", "--no-block", instances[1]])
            .assert()
            .success();
        finish_profile_without_restart(instances[0])
            .stderr(predicate::str::contains("ProtectHome=read-only"));

        fs::remove_file(home_file).unwrap();
        remove_unit(&unit_path);
    }

    #[test]
    fn reset_profiled_unit() {
        // Reset by the template name, which restarts its running instances
        let service_name = "shh-reset-test@a";
        let unit_path = install_unit(
            "shh-reset-test@",
            "[Service]\nExecStart=/bin/sleep infinity\n",
        );
        start_profile(service_name, &[]);
        wait_active(service_name);
        let fragment_dir = format!("/run/systemd/system/{}", fragment_dir(service_name));
        assert_eq!(fs::read_dir(&fragment_dir).unwrap().count(), 2);
        let profiled_run = invocation_id(service_name);

        assert_service_command_succeeds(
            Command::new(shh_bin()).args(["service", "reset", "shh-reset-test@"]),
            service_name,
        );
        assert_eq!(fs::read_dir(&fragment_dir).unwrap().count(), 0);
        assert_ne!(invocation_id(service_name), profiled_run);

        assert_systemctl_succeeds("stop", service_name);
        remove_unit(&unit_path);
    }
}
