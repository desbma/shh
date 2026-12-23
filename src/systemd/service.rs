//! Systemd service actions

use std::{
    env, fmt,
    fs::{self, File},
    io::{self, BufRead as _, BufWriter, Write},
    iter,
    num::ParseIntError,
    ops::RangeInclusive,
    path::PathBuf,
    process::{Command, Stdio},
    str::FromStr,
    thread::sleep,
    time::{Duration, Instant},
};

use anyhow::Context as _;
use itertools::Itertools as _;
use rand::RngExt as _;
use strum::VariantArray as _;

use super::InstanceKind;
use crate::{
    cl::{HardeningOptions, OPTIONAL_PATH_PREFIX, TracerCapability, UNSANDBOXED_PATH_PREFIX},
    systemd::{
        JournalCursor,
        config::{self, UnitConfig},
        journal::ProfilingLogError,
        options::OptionWithValue,
    },
};

const PROFILING_FRAGMENT_NAME: &str = "profile";
const HARDENING_FRAGMENT_NAME: &str = "harden";
/// Syscall category and syscalls profiling adds to those of a service
const PROFILING_SYSCALLS: &str = "@debug capget capset flock pipe2 prctl signalfd4 waitid";
/// Command line prefix running the command without sandboxing
/// See <https://www.freedesktop.org/software/systemd/man/255/systemd.service.html#Command%20lines>
const UNSANDBOXED_PREFIX: char = '+';

pub(crate) struct Service {
    pub name: String,
    pub arg: Option<String>,
    pub instance: InstanceKind,
}

/// Systemd "exposure level", to rate service security.
/// The lower, the better
pub(crate) struct ExposureLevel(u8);

impl TryFrom<f64> for ExposureLevel {
    type Error = anyhow::Error;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        const RANGE: RangeInclusive<f64> = 0.0..=10.0;
        anyhow::ensure!(
            RANGE.contains(&value),
            "Value not in range [{:.1}; {:.1}]",
            RANGE.start(),
            RANGE.end()
        );
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(Self((value * 10.0) as u8))
    }
}

impl fmt::Display for ExposureLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.1}", f64::from(self.0) / 10.0)
    }
}

/// Systemd unique instance invocation identifier
pub(crate) struct InvocationId(u128);

impl FromStr for InvocationId {
    type Err = ParseIntError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(u128::from_str_radix(s, 16)?))
    }
}

impl fmt::Display for InvocationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl InvocationId {
    pub(crate) fn from_env() -> Option<Self> {
        env::var("INVOCATION_ID").ok()?.parse::<Self>().ok()
    }
}

impl Service {
    pub(crate) fn new(unit: &str, instance: InstanceKind) -> anyhow::Result<Self> {
        const UNSUPPORTED_UNIT_SUFFIXS: [&str; 10] = [
            ".socket",
            ".device",
            ".mount",
            ".automount",
            ".swap",
            ".target",
            ".path",
            ".timer",
            ".slice",
            ".scope",
        ];
        if let Some(suffix) = UNSUPPORTED_UNIT_SUFFIXS.iter().find(|s| unit.ends_with(*s)) {
            let type_ = suffix.split_at(1).1;
            anyhow::bail!("Unit type {type_:?} is not supported");
        }
        let unit = unit.strip_suffix(".service").unwrap_or(unit);
        if let Some((name, arg)) = unit.split_once('@') {
            Ok(Self {
                name: name.to_owned(),
                arg: Some(arg.to_owned()),
                instance,
            })
        } else {
            Ok(Self {
                name: unit.to_owned(),
                arg: None,
                instance,
            })
        }
    }

    pub(crate) fn unit_name(&self) -> String {
        format!(
            "{}{}.service",
            self.name,
            if let Some(arg) = self.arg.as_ref() {
                format!("@{arg}")
            } else {
                String::new()
            }
        )
    }

    /// Get systemd "exposure level" for the service (0-100).
    /// 100 means extremely exposed (no hardening), 0 means so sandboxed it can't do much.
    /// Although this is a very crude heuristic, below 40-50 is generally good.
    pub(crate) fn get_exposure_level(&self) -> anyhow::Result<ExposureLevel> {
        let mut cmd = Command::new("systemd-analyze");
        cmd.arg("security");
        if matches!(self.instance, InstanceKind::User) {
            cmd.arg("--user");
        }
        let output = cmd
            .arg(self.unit_name())
            .env("LANG", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "systemd-analyze failed: {}",
            output.status
        );
        let last_line = output
            .stdout
            .lines()
            .map_while(Result::ok)
            .last()
            .context("Failed to read systemd-analyze output")?;
        let val_f = last_line
            .rsplit(' ')
            .nth(2)
            .and_then(|v| v.parse::<f64>().ok())
            .ok_or_else(|| anyhow::anyhow!("Failed to parse exposure level"))?;
        val_f.try_into()
    }

    pub(crate) fn add_profile_fragment(
        &self,
        hardening_opts: &HardeningOptions,
    ) -> anyhow::Result<()> {
        // Check first if our fragment does not yet exist
        let fragment_path = self.fragment_path(PROFILING_FRAGMENT_NAME, false);
        anyhow::ensure!(
            !fragment_path.is_file(),
            "Fragment config already exists at {fragment_path:?}"
        );
        let harden_fragment_path = self.fragment_path(HARDENING_FRAGMENT_NAME, true);
        anyhow::ensure!(
            !harden_fragment_path.is_file(),
            "Hardening config already exists at {harden_fragment_path:?} and may conflict with profiling"
        );

        // Read current config
        let current_config = self
            .read_config()
            .context("Failed to read service config")?;
        // strace gets the capabilities it needs that the service lacks, and the profiled commands start without them
        let unit_name = |cap: &TracerCapability| format!("CAP_{}", cap.to_string().to_uppercase());
        let lists_capability = |caps: &str, cap: &TracerCapability| {
            caps.split(' ')
                .any(|c| c.eq_ignore_ascii_case(&unit_name(cap)))
        };
        let added_caps: Vec<_> = if matches!(self.instance, InstanceKind::System) {
            let ambient_caps = self.property("AmbientCapabilities")?;
            TracerCapability::VARIANTS
                .iter()
                .filter(|cap| !lists_capability(&ambient_caps, cap))
                .copied()
                .collect()
        } else {
            Vec::new()
        };
        let launcher_arg = if added_caps.is_empty() {
            String::new()
        } else {
            format!(" --drop-caps {}", added_caps.iter().join(","))
        };

        // Profile data dir
        // %t maps to /run for system instances or $XDG_RUNTIME_DIR (usually /run/user/[UID]) for user instances
        // %I separates profile data by the unescaped template instance name
        let mut rng = rand::rng();
        let profile_data_dir = format!(
            "{}-profile-data_{:08x}_%I",
            env!("CARGO_BIN_NAME"),
            rng.random::<u32>()
        );

        let shh_bin = env::current_exe()?
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("Unable to decode current executable path"))?
            .to_owned();
        let shh_common_args = self
            .instance
            .to_cmd_args()
            .into_iter()
            .chain(hardening_opts.to_cmd_args())
            .join(" ");
        let service_type = self.property("Type")?;
        let forking = service_type == "forking";
        // Without a PID file, systemd only finds the main process if no profiling process is in the unit's control group
        let move_cmd = (forking && self.property("PIDFile")?.is_empty())
            .then(|| format!("{shh_bin} move-profiling-processes"));
        let exec_lines = profiling_exec_lines(
            &current_config,
            &format!("{shh_bin} run {shh_common_args}{launcher_arg}"),
            &format!("{shh_bin} merge-profile-data {shh_common_args}"),
            &profile_data_dir,
            forking,
            move_cmd.as_deref(),
        )?;

        // Build new fragment
        let mut fragment = Vec::new();
        Self::write_fragment_header(&mut fragment)?;
        writeln!(fragment, "[Service]")?;
        if !added_caps.is_empty() {
            writeln!(
                fragment,
                "AmbientCapabilities={}",
                added_caps.iter().map(unit_name).join(" ")
            )?;
            // The ambient set stays within the bounding set, which a line without `~` extends
            let bounding_caps = self.property("CapabilityBoundingSet")?;
            let unbounded_caps: Vec<_> = added_caps
                .iter()
                .filter(|cap| !lists_capability(&bounding_caps, cap))
                .map(unit_name)
                .collect();
            if !unbounded_caps.is_empty() {
                writeln!(
                    fragment,
                    "CapabilityBoundingSet={}",
                    unbounded_caps.join(" ")
                )?;
            }
        }
        if service_type.starts_with("notify") {
            // needed because strace becomes the main process
            writeln!(fragment, "NotifyAccess=all")?;
        }
        if move_cmd.is_some() && self.property("Delegate")? == "no" {
            // Allow the sub-control-group, with no controller
            writeln!(fragment, "Delegate=")?;
            // Delegation changes the default policy
            let oom_policy = self.property("OOMPolicy")?;
            writeln!(fragment, "OOMPolicy={oom_policy}")?;
        }
        writeln!(fragment, "Environment=RUST_BACKTRACE=1")?;
        if !current_config
            .values("Service", "SystemCallFilter")
            .is_empty()
        {
            // Allow the syscalls profiling adds to the service's, only if a syscall filter is already in place,
            // otherwise it becomes a whitelist
            writeln!(fragment, "SystemCallFilter={PROFILING_SYSCALLS}")?;
        }
        if cfg!(debug_assertions) {
            // strace parsing may slow down enough to risk reaching some service timeouts,
            // but some services also never stop if we set this unconditionally to infinity
            for timeout_config in ["TimeoutStartSec", "TimeoutStopSec"] {
                let timeout = if let Some(timeout) = current_config
                    .values("Service", timeout_config)
                    .last()
                    .and_then(|t| systemd_duration::stdtime::parse(t).ok())
                {
                    // Double timeout if we have one
                    format!("{}s", timeout.as_secs() * 2)
                } else {
                    // Default to infinity
                    "infinity".into()
                };
                writeln!(fragment, "{timeout_config}={timeout}")?;
            }
        }
        writeln!(fragment, "KillMode=control-group")?;
        writeln!(fragment, "StandardOutput=journal")?;

        writeln!(fragment, "RuntimeDirectory={profile_data_dir}")?;

        for line in exec_lines {
            writeln!(fragment, "{line}")?;
        }

        if !current_config.values("Service", "ExecReload").is_empty() {
            log::warn!(
                "The service has ExecReload= commands: reload it while it is profiled, otherwise the generated options may break them"
            );
        }

        // Write it last, as a fragment left by a failure blocks the next profiling
        #[expect(clippy::unwrap_used)] // fragment_path guarantees by construction we have a parent
        fs::create_dir_all(fragment_path.parent().unwrap())?;
        fs::write(&fragment_path, fragment)?;
        log::info!("Config fragment written in {fragment_path:?}");
        Ok(())
    }

    pub(crate) fn remove_profile_fragment(&self) -> anyhow::Result<()> {
        let fragment_path = self.fragment_path(PROFILING_FRAGMENT_NAME, false);
        fs::remove_file(&fragment_path)?;
        log::info!("{fragment_path:?} removed");
        // let mut parent_dir = fragment_path;
        // while let Some(parent_dir) = parent_dir.parent() {
        //     if fs::remove_dir(parent_dir).is_err() {
        //         // Likely directory not empty
        //         break;
        //     }
        //     log::info!("{parent_dir:?} removed");
        // }
        Ok(())
    }

    pub(crate) fn remove_hardening_fragment(&self) -> anyhow::Result<()> {
        let fragment_path = self.fragment_path(HARDENING_FRAGMENT_NAME, true);
        fs::remove_file(&fragment_path)?;
        log::info!("{fragment_path:?} removed");
        Ok(())
    }

    pub(crate) fn rename_hardening_fragment(&self) -> anyhow::Result<bool> {
        let fragment_path = self.fragment_path(HARDENING_FRAGMENT_NAME, true);
        if !fragment_path.is_file() {
            return Ok(false);
        }
        let timestamp = jiff::Timestamp::now().strftime("%Y%m%dT%H%M%SZ");
        let dest_fragment_path = fragment_path.with_added_extension(format!("old.{timestamp}"));
        fs::rename(&fragment_path, &dest_fragment_path)?;
        log::info!("{fragment_path:?} moved to {dest_fragment_path:?}");
        Ok(true)
    }

    pub(crate) fn add_hardening_fragment(
        &self,
        opts: Vec<OptionWithValue<String>>,
    ) -> anyhow::Result<PathBuf> {
        let fragment_path = self.fragment_path(HARDENING_FRAGMENT_NAME, true);
        #[expect(clippy::unwrap_used)]
        fs::create_dir_all(fragment_path.parent().unwrap())?;

        let mut fragment_file = BufWriter::new(File::create(&fragment_path)?);
        Self::write_fragment_header(&mut fragment_file)?;
        writeln!(fragment_file, "[Service]")?;
        for opt in opts {
            writeln!(fragment_file, "{opt}")?;
        }

        log::info!("Config fragment written in {fragment_path:?}");
        Ok(fragment_path)
    }

    fn write_fragment_header<W>(writer: &mut W) -> io::Result<()>
    where
        W: Write,
    {
        writeln!(
            writer,
            "# This file has been autogenerated by {} v{}",
            env!("CARGO_BIN_NAME"),
            env!("CARGO_PKG_VERSION"),
        )
    }

    pub(crate) fn reload_unit_config(&self) -> anyhow::Result<()> {
        let mut cmd = Command::new("systemctl");
        if matches!(self.instance, InstanceKind::User) {
            cmd.arg("--user");
        }
        let status = cmd.arg("daemon-reload").status()?;
        anyhow::ensure!(status.success(), "systemctl failed: {status}");
        Ok(())
    }

    pub(crate) fn reset_failed(&self) -> anyhow::Result<()> {
        let unit_name = self.unit_name();
        log::info!("reset-failed {unit_name}");
        let mut cmd = Command::new("systemctl");
        cmd.arg("reset-failed");
        if matches!(self.instance, InstanceKind::User) {
            cmd.arg("--user");
        }
        let output = cmd.arg(&unit_name).output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim_end();
        anyhow::ensure!(
            output.status.success() || self.is_not_loaded_error(stderr),
            "systemctl failed: {status}: {stderr}",
            status = output.status
        );
        Ok(())
    }

    /// Check if a `systemctl` error message reports this unit is not loaded
    fn is_not_loaded_error(&self, msg: &str) -> bool {
        // Unit names can contain ':' but not spaces
        msg.split_once(": ").is_some_and(|(_, err)| {
            err == format!("Unit {unit_name} not loaded.", unit_name = self.unit_name())
        })
    }

    pub(crate) fn action(&self, verb: &str, block: bool) -> anyhow::Result<()> {
        let unit_name = self.unit_name();
        log::info!("{verb} {unit_name}");
        let mut cmd = vec![verb];
        if matches!(self.instance, InstanceKind::User) {
            cmd.push("--user");
        }
        if !block {
            cmd.push("--no-block");
        }
        cmd.push(&unit_name);
        let status = Command::new("systemctl").args(cmd).status()?;
        anyhow::ensure!(status.success(), "systemctl failed: {status}");
        Ok(())
    }

    pub(crate) fn profiling_result_retry(
        &self,
        cursor: &JournalCursor,
        invocation: &InvocationId,
    ) -> anyhow::Result<Vec<OptionWithValue<String>>> {
        // DefaultTimeoutStopSec is typically 90s and services can dynamically extend it
        // See https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html#TimeoutStopSec=
        const PROFILING_RESULT_TIMEOUT: Duration = Duration::from_secs(90);
        const PROFILING_RESULT_USLEEP: Duration = Duration::from_millis(300);
        const PROFILING_RESULT_WARN_DELAY: Duration = Duration::from_secs(3);

        // For user units or under load, sometimes journalctl does not have the logs yet, so retry with a delay
        let time_start = Instant::now();
        let mut slow_result_warned = false;
        loop {
            match cursor.profiling_result(self, invocation) {
                Ok(opts) => return Ok(opts),
                Err(err) => match err {
                    ProfilingLogError::Incomplete { .. } => {
                        let now = Instant::now();
                        let waited = now.saturating_duration_since(time_start);
                        if waited > PROFILING_RESULT_TIMEOUT {
                            return Err(err).context("Timeout waiting for profiling result");
                        } else if !slow_result_warned && (waited > PROFILING_RESULT_WARN_DELAY) {
                            log::warn!(
                                "Profiling result is not available after {}s ({}), this can be caused by slow service shutdown. Will retry and wait up to {}s",
                                PROFILING_RESULT_WARN_DELAY.as_secs(),
                                err,
                                PROFILING_RESULT_TIMEOUT.as_secs()
                            );
                            slow_result_warned = true;
                        }
                    }
                    ProfilingLogError::Other(_) => {
                        return Err(err)
                            .context("Failed to parse profiling result from journalctl output");
                    }
                },
            }
            sleep(PROFILING_RESULT_USLEEP);
        }
    }

    fn fragment_path(&self, name: &str, persistent: bool) -> PathBuf {
        // https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html#System%20Unit%20Search%20Path
        let base_dir = if persistent {
            let etc = "/etc";
            match self.instance {
                InstanceKind::System => etc.to_owned(),
                InstanceKind::User => {
                    // Use /etc if we can, which affects all user instances, otherwise use per user XDG dir
                    let aflags = nix::unistd::AccessFlags::R_OK
                        .union(nix::unistd::AccessFlags::W_OK)
                        .union(nix::unistd::AccessFlags::X_OK);
                    if nix::unistd::access(etc, aflags).is_ok() {
                        etc.to_owned()
                    } else {
                        #[expect(clippy::unwrap_used)]
                        env::var_os("XDG_CONFIG_DIR")
                            .or_else(|| {
                                env::var_os("HOME").map(|h| {
                                    PathBuf::from(h).join(".config").as_os_str().to_owned()
                                })
                            })
                            .and_then(|p| p.to_str().map(ToOwned::to_owned))
                            .unwrap()
                    }
                }
            }
        } else {
            match self.instance {
                InstanceKind::System => "/run".to_owned(),
                InstanceKind::User => env::var_os("XDG_RUNTIME_DIR")
                    .and_then(|p| p.to_str().map(ToOwned::to_owned))
                    .unwrap_or_else(|| format!("/run/user/{}", nix::unistd::getuid().as_raw())),
            }
        };
        [
            &base_dir,
            "systemd",
            &self.instance.to_string(),
            &format!(
                "{}{}.service.d",
                self.name,
                if self.arg.is_some() { "@" } else { "" }
            ),
            &format!("zz_{}-{}.conf", env!("CARGO_BIN_NAME"), name),
        ]
        .iter()
        .collect()
    }

    fn read_config(&self) -> anyhow::Result<UnitConfig> {
        // Note: we could use 'systemctl show -p xxx' but its output is different from config
        // files, and we would need to interpret it anyway
        let fragment_path = self.property("FragmentPath")?;
        let dropin_paths = self.property("DropInPaths")?;
        let dropin_paths = shlex::split(&dropin_paths)
            .ok_or_else(|| anyhow::anyhow!("Unable to split drop-in paths {dropin_paths:?}"))?;
        let mut config = UnitConfig::default();
        let fragment = fs::read(&fragment_path)
            .with_context(|| format!("Failed to read {fragment_path:?}"))?;
        config
            .add_file(&fragment)
            .with_context(|| format!("Failed to parse {fragment_path:?}"))?;
        // Like systemd, an error stops parsing a drop-in, but keeps the unit
        for path in dropin_paths {
            let dropin = fs::read(&path).with_context(|| format!("Failed to read {path:?}"))?;
            if let Err(err) = config.add_file(&dropin) {
                log::warn!("Ignoring the rest of {path:?}: {err:#}");
            }
        }
        Ok(config)
    }

    fn property(&self, prop: &str) -> anyhow::Result<String> {
        let unit_name = self.unit_name();
        let mut cmd = vec!["show", "-p", prop];
        if matches!(self.instance, InstanceKind::User) {
            cmd.push("--user");
        }
        cmd.push(&unit_name);
        let output = Command::new("systemctl").args(cmd).output()?;
        anyhow::ensure!(
            output.status.success(),
            "systemctl failed: {}",
            output.status
        );
        let value = String::from_utf8_lossy(&output.stdout)
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("Unexpected systemctl show output"))?
            .1
            .trim_ascii_end()
            .to_owned();
        Ok(value)
    }

    pub(crate) fn invocation_id(&self) -> anyhow::Result<InvocationId> {
        self.property("InvocationID")?
            .parse()
            .context("Failed to parse invocation id")
    }
}

/// Build the `Exec*=` lines running the commands of a service through a profiling command, then merging their profiles,
/// `forking` telling whether the service is of this type, and `move_cmd` moving the profiling processes of its start
/// command
fn profiling_exec_lines(
    config: &UnitConfig,
    run_cmd: &str,
    merge_cmd: &str,
    profile_data_dir: &str,
    forking: bool,
    move_cmd: Option<&str>,
) -> anyhow::Result<Vec<String>> {
    // Control commands run without sandboxing too under this setting
    let permissions_start_only = config
        .boolean("Service", "PermissionsStartOnly")
        .unwrap_or(false);
    let mut lines = Vec::new();
    let mut profile_data_paths = Vec::new();
    // In execution order, with whether a profiled instance may stop without having run the commands
    for (directive, optional) in [
        ("ExecStartPre", false),
        ("ExecStart", false),
        ("ExecStartPost", false),
        ("ExecReload", true),
        ("ExecStop", true),
        ("ExecStopPost", true),
    ] {
        let cmds: Vec<_> = config
            .values("Service", directive)
            .into_iter()
            .map(config::exec_commands)
            .flatten_ok()
            .collect::<anyhow::Result<_>>()
            .with_context(|| format!("Failed to parse {directive}="))?;
        let unsandboxed_directive = directive != "ExecStart" && permissions_start_only;
        if !cmds.is_empty() {
            lines.push(format!("{directive}="));
        }
        if let Some(move_cmd) = move_cmd
            && directive == "ExecStartPost"
        {
            lines.push(format!("{directive}={UNSANDBOXED_PREFIX}{move_cmd}"));
        }
        for config::ExecCommand {
            prefixes,
            program,
            argv0,
            args,
        } in cmds
        {
            let cmd = iter::once(&program).chain(&argv0).chain(&args).join(" ");
            let index = profile_data_paths.len() + 1;
            let mut profile = format!("%t/{profile_data_dir}/{index:03}");
            log::debug!("Profiling {directive}= command {cmd:?} into {profile:?}");
            // The prefixes apply to the command through `shh run`
            lines.push(format!(
                "{directive}={prefixes}{run_cmd} -p {profile}{argv0_arg}{forking_arg} -- {cmd}",
                argv0_arg = if argv0.is_some() { " --argv0" } else { "" },
                forking_arg = if forking && directive == "ExecStart" {
                    " --forking"
                } else {
                    ""
                },
            ));
            if optional {
                profile.insert_str(0, OPTIONAL_PATH_PREFIX);
            }
            if unsandboxed_directive || prefixes.contains(UNSANDBOXED_PREFIX) {
                profile.insert_str(0, UNSANDBOXED_PATH_PREFIX);
            }
            profile_data_paths.push(profile);
        }
    }

    // Add invocation that merges previous profiles
    lines.push(format!(
        "ExecStopPost={merge_cmd} {paths}",
        paths = profile_data_paths.join(" ")
    ));
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_loaded_error() {
        let service = Service::new("foo@a:b", InstanceKind::System).unwrap();
        assert!(service.is_not_loaded_error(
            "Failed to reset failed state of unit foo@a:b.service: Unit foo@a:b.service not loaded."
        ));
    }

    #[test]
    fn not_loaded_error_other_unit() {
        let service = Service::new("foo", InstanceKind::System).unwrap();
        assert!(!service.is_not_loaded_error(
            "Failed to reset failed state of unit bar.service: Unit bar.service not loaded."
        ));
    }

    #[test]
    fn not_loaded_error_other_error() {
        let service = Service::new("foo", InstanceKind::System).unwrap();
        assert!(!service.is_not_loaded_error(
            "Failed to reset failed state of unit foo.service: Access denied"
        ));
    }

    #[test]
    fn profiling_exec_lines_directives() {
        for (permissions_start_only, marker, forking, forking_arg, move_line) in [
            ("yes", "+", false, "", ""),
            ("no", "", true, " --forking", "ExecStartPost=+MOVE\n"),
        ] {
            let move_cmd = forking.then_some("MOVE");
            let mut config = UnitConfig::default();
            config
                .add_file(
                    format!(
                        "[Service]\nPermissionsStartOnly={permissions_start_only}\n\
                         ExecStopPost=-/bin/i\nExecStop=/bin/g ; +/bin/h\nExecReload=-/bin/f x\n\
                         ExecStartPost=/bin/e\nExecStart=@/bin/c label y\nExecStart=+/bin/d\n\
                         ExecStartPre=/bin/b\nExecCondition=/bin/a\n"
                    )
                    .as_bytes(),
                )
                .unwrap();
            assert_eq!(
                profiling_exec_lines(&config, "RUN", "MERGE", "DIR", forking, move_cmd)
                    .unwrap()
                    .join("\n"),
                format!(
                    "ExecStartPre=\n\
                     ExecStartPre=RUN -p %t/DIR/001 -- /bin/b\n\
                     ExecStart=\n\
                     ExecStart=RUN -p %t/DIR/002 --argv0{forking_arg} -- /bin/c label y\n\
                     ExecStart=+RUN -p %t/DIR/003{forking_arg} -- /bin/d\n\
                     ExecStartPost=\n\
                     {move_line}\
                     ExecStartPost=RUN -p %t/DIR/004 -- /bin/e\n\
                     ExecReload=\n\
                     ExecReload=-RUN -p %t/DIR/005 -- /bin/f x\n\
                     ExecStop=\n\
                     ExecStop=RUN -p %t/DIR/006 -- /bin/g\n\
                     ExecStop=+RUN -p %t/DIR/007 -- /bin/h\n\
                     ExecStopPost=\n\
                     ExecStopPost=-RUN -p %t/DIR/008 -- /bin/i\n\
                     ExecStopPost=MERGE {marker}%t/DIR/001 %t/DIR/002 +%t/DIR/003 {marker}%t/DIR/004 \
                     {marker}?%t/DIR/005 {marker}?%t/DIR/006 +?%t/DIR/007 {marker}?%t/DIR/008"
                )
            );
        }
    }
}
