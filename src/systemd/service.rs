//! Systemd service actions

use std::{
    collections::BTreeSet,
    env, fmt,
    fs::{self, File},
    io::{self, BufRead as _, BufWriter, Write},
    iter,
    ops::RangeInclusive,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::Context as _;
use itertools::Itertools as _;
use rand::RngExt as _;
use strum::VariantArray as _;

use super::InstanceKind;
use crate::{
    cl::{HardeningOptions, OPTIONAL_PATH_PREFIX, TracerCapability, UNSANDBOXED_PATH_PREFIX},
    profile::InstanceProfile,
    systemd::config::{self, UnitConfig},
};

const PROFILING_FRAGMENT_NAME: &str = "profile";
const HARDENING_FRAGMENT_NAME: &str = "harden";
/// Profile data directory prefix
const PROFILE_DATA_DIR_PREFIX: &str = concat!(env!("CARGO_BIN_NAME"), "-profile-data_");
/// Syscall category and syscalls profiling adds to those of a service
const PROFILING_SYSCALLS: &str = "@debug capget capset flock getdents64 pipe2 prctl readlink readlinkat signalfd4 tgkill unlink unlinkat waitid";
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

    /// Write the profiling fragment, failing if it does not suit one of `instances`
    pub(crate) fn add_profile_fragment(
        &self,
        hardening_opts: &HardeningOptions,
        instances: &[Self],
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

        let id = rand::rng().random();
        let profiles_dir = self.profiles_dir();
        let fragment = self.profile_fragment(hardening_opts, id, &profiles_dir)?;
        for instance in instances {
            anyhow::ensure!(
                instance.profile_fragment(hardening_opts, id, &profiles_dir)? == fragment,
                "{other} is running with other commands or settings than {named}, and cannot be profiled with it",
                other = instance.unit_name(),
                named = self.unit_name()
            );
        }

        if !self
            .read_config()?
            .values("Service", "ExecReload")
            .is_empty()
        {
            log::warn!(
                "The service has ExecReload= commands: reload it while it is profiled, otherwise the generated options may break them"
            );
        }

        // Write it last, as a fragment left by a failure blocks the next profiling
        fs::create_dir_all(profiles_dir)?;
        fs::write(&fragment_path, fragment)?;
        log::info!("Config fragment written in {fragment_path:?}");
        Ok(())
    }

    /// Build the profiling fragment, `id` naming its profile data directory
    fn profile_fragment(
        &self,
        hardening_opts: &HardeningOptions,
        id: u32,
        profiles_dir: &Path,
    ) -> anyhow::Result<Vec<u8>> {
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
        let profile_data_dir = format!("{PROFILE_DATA_DIR_PREFIX}{id:08x}_%I");
        let mut profile_path = profiles_dir.join("%n");
        if matches!(self.instance, InstanceKind::System) {
            // The service may mount over /run
            profile_path = Path::new("/proc/1/root").join(profile_path.strip_prefix("/")?);
        }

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

        writeln!(fragment, "RuntimeDirectory={profile_data_dir}")?;
        write_runtime_directory_env(&mut fragment, &current_config)?;

        write_profiling_exec_lines(
            &mut fragment,
            &current_config,
            &format!("{shh_bin} run {shh_common_args}{launcher_arg}"),
            &format!("{shh_bin} merge-profile-data {shh_common_args}"),
            &profile_data_dir,
            &profile_path,
            forking,
            move_cmd.as_deref(),
        )?;
        Ok(fragment)
    }

    pub(crate) fn remove_profile_fragment(&self) -> anyhow::Result<()> {
        let fragment_path = self.fragment_path(PROFILING_FRAGMENT_NAME, false);
        fs::remove_file(&fragment_path)?;
        log::info!("{fragment_path:?} removed");
        fs::remove_dir_all(self.profiles_dir())?;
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

    pub(crate) fn add_hardening_fragment(&self, opts: &str) -> anyhow::Result<PathBuf> {
        let fragment_path = self.fragment_path(HARDENING_FRAGMENT_NAME, true);
        #[expect(clippy::unwrap_used)]
        fs::create_dir_all(fragment_path.parent().unwrap())?;

        let mut fragment_file = BufWriter::new(File::create(&fragment_path)?);
        Self::write_fragment_header(&mut fragment_file)?;
        writeln!(fragment_file, "[Service]\n{opts}")?;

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

    fn systemctl(&self) -> Command {
        let mut cmd = Command::new("systemctl");
        if matches!(self.instance, InstanceKind::User) {
            cmd.arg("--user");
        }
        cmd
    }

    /// Get the standard output of a `systemctl` command
    fn systemctl_stdout(&self, args: &[&str]) -> anyhow::Result<String> {
        let output = self.systemctl().args(args).output()?;
        anyhow::ensure!(
            output.status.success(),
            "systemctl failed: {}",
            output.status
        );
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    pub(crate) fn reload_unit_config(&self) -> anyhow::Result<()> {
        let status = self.systemctl().arg("daemon-reload").status()?;
        anyhow::ensure!(status.success(), "systemctl failed: {status}");
        Ok(())
    }

    pub(crate) fn reset_failed(&self) -> anyhow::Result<()> {
        let unit_name = self.unit_name();
        log::info!("reset-failed {unit_name}");
        let output = self
            .systemctl()
            .args(["reset-failed", &unit_name])
            .output()?;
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

    /// Run a `systemctl` verb on instances, all at once
    pub(crate) fn action(&self, verb: &str, instances: &[Self], block: bool) -> anyhow::Result<()> {
        let unit_names: Vec<_> = instances.iter().map(Self::unit_name).collect();
        let action = format!("{verb} {}", unit_names.join(" "));
        log::info!("{action}");
        let mut cmd = self.systemctl();
        if !block {
            cmd.arg("--no-block");
        }
        let status = cmd.arg(verb).args(&unit_names).status()?;
        anyhow::ensure!(status.success(), "Failed to {action}: {status}");
        Ok(())
    }

    /// Get the directory of the instance profiles
    fn profiles_dir(&self) -> PathBuf {
        self.fragment_path(PROFILING_FRAGMENT_NAME, false)
            .with_extension("profiles")
    }

    /// List the service, then the other running instances of its template
    pub(crate) fn instances(&self) -> anyhow::Result<Vec<Self>> {
        let id = match self.arg.as_deref() {
            None | Some("") => self.unit_name(),
            // Units are listed under their canonical name, which a template alone lacks
            Some(_) => self.property("Id")?,
        };
        let template = Self::new(&id, self.instance.clone())?.name;
        let mut unit_names = vec![id];
        if self.arg.is_some() {
            let units = self.systemctl_stdout(&[
                "list-units",
                "--plain",
                "--no-legend",
                "--full",
                "--state=active,activating,reloading,deactivating",
                &format!("{template}@*.service"),
            ])?;
            for line in units.lines() {
                let unit_name = line
                    .split_ascii_whitespace()
                    .next()
                    .with_context(|| format!("Unexpected systemctl list-units line {line:?}"))?;
                unit_names.push(unit_name.to_owned());
            }
        }
        unit_names
            .iter()
            .unique()
            .map(|unit_name| Self::new(unit_name, self.instance.clone()))
            .collect()
    }

    pub(crate) fn is_profiled(&self) -> anyhow::Result<bool> {
        let fragment_path = self.fragment_path(PROFILING_FRAGMENT_NAME, false);
        Ok(self
            .dropin_paths()?
            .iter()
            .any(|path| fragment_path == Path::new(path)))
    }

    /// Check if the service is waiting for its current run to stop, before starting again
    pub(crate) fn is_restarting(&self) -> anyhow::Result<bool> {
        let jobs =
            self.systemctl_stdout(&["list-jobs", "--no-legend", "--full", &self.property("Id")?])?;
        // The columns are the job ID, the unit, the job type, and its state
        Ok(jobs
            .lines()
            .any(|line| line.split_ascii_whitespace().nth(2) == Some("restart")))
    }

    /// Read the profiles of the instances profiled since the profiling fragment was written, failing if one of
    /// `instances` has none
    pub(crate) fn read_profiles(&self, instances: &[Self]) -> anyhow::Result<Vec<InstanceProfile>> {
        let dir = self.profiles_dir();
        for instance in instances {
            let path = dir.join(instance.property("Id")?);
            anyhow::ensure!(path.try_exists()?, "Missing profile {path:?}");
        }
        let mut paths = fs::read_dir(&dir)
            .with_context(|| format!("Failed to read {dir:?}"))?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<io::Result<Vec<_>>>()?;
        paths.sort_unstable();
        paths
            .iter()
            .map(|path| InstanceProfile::read(path))
            .collect()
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

    fn dropin_paths(&self) -> anyhow::Result<Vec<String>> {
        let paths = self.property("DropInPaths")?;
        shlex::split(&paths)
            .ok_or_else(|| anyhow::anyhow!("Unable to split drop-in paths {paths:?}"))
    }

    fn read_config(&self) -> anyhow::Result<UnitConfig> {
        // Note: we could use 'systemctl show -p xxx' but its output is different from config
        // files, and we would need to interpret it anyway
        let fragment_path = self.property("FragmentPath")?;
        let mut config = UnitConfig::default();
        let fragment = fs::read(&fragment_path)
            .with_context(|| format!("Failed to read {fragment_path:?}"))?;
        config
            .add_file(&fragment)
            .with_context(|| format!("Failed to parse {fragment_path:?}"))?;
        // Like systemd, an error stops parsing a drop-in, but keeps the unit
        for path in self.dropin_paths()? {
            let dropin = fs::read(&path).with_context(|| format!("Failed to read {path:?}"))?;
            if let Err(err) = config.add_file(&dropin) {
                log::warn!("Ignoring the rest of {path:?}: {err:#}");
            }
        }
        Ok(config)
    }

    pub(crate) fn property(&self, prop: &str) -> anyhow::Result<String> {
        let value = self.systemctl_stdout(&["show", "-P", prop, &self.unit_name()])?;
        anyhow::ensure!(value.ends_with('\n'), "Unexpected systemctl show output");
        Ok(value.trim_ascii_end().to_owned())
    }
}

/// Write the lines restoring the `RUNTIME_DIRECTORY` variable a service has without profiling
fn write_runtime_directory_env<W>(writer: &mut W, config: &UnitConfig) -> anyhow::Result<()>
where
    W: Write,
{
    let words = |key| -> anyhow::Result<Vec<_>> {
        config
            .values("Service", key)
            .into_iter()
            .map(config::raw_words)
            .flatten_ok()
            .collect::<anyhow::Result<_>>()
            .with_context(|| format!("Failed to parse {key}="))
    };
    // A value set by the unit wins over the one systemd builds
    if words("Environment")?.iter().any(|word| {
        word.replace(['"', '\''], "")
            .starts_with("RUNTIME_DIRECTORY=")
    }) {
        return Ok(());
    }
    let base_dir = Path::new("%t");
    let mut dirs = BTreeSet::new();
    for word in words("RuntimeDirectory")? {
        anyhow::ensure!(
            !word.contains(['"', '\'', '\\']),
            "Unsupported quote or backslash in RuntimeDirectory= entry {word:?}"
        );
        // The link and flags of an entry are not in the variable
        let name = word.split_once(':').map_or(word.as_str(), |(name, _)| name);
        // Simplifies the path like systemd does
        let dir: PathBuf = base_dir.join(name).components().collect();
        // Like systemd, ignore absolute, empty, private and parent paths
        if !Path::new(name).is_absolute()
            && dir != base_dir
            && !dir.starts_with(base_dir.join("private"))
            && !dir.components().contains(&Component::ParentDir)
        {
            dirs.insert(dir);
        }
    }
    writeln!(
        writer,
        "Environment=RUNTIME_DIRECTORY={value}",
        value = dirs.iter().map(|dir| dir.display()).join(":")
    )?;
    if dirs.is_empty() {
        // Remove empty values, preserving nonempty `EnvironmentFile=` overrides
        writeln!(writer, "UnsetEnvironment=RUNTIME_DIRECTORY=")?;
    }
    Ok(())
}

/// Write the `Exec*=` lines running the commands of a service through a profiling command, then merging their profiles,
/// `forking` telling whether the service is of this type, and `move_cmd` moving the profiling processes of its start
/// command
#[expect(clippy::too_many_arguments)]
fn write_profiling_exec_lines<W>(
    writer: &mut W,
    config: &UnitConfig,
    run_cmd: &str,
    merge_cmd: &str,
    profile_data_dir: &str,
    profile_path: &Path,
    forking: bool,
    move_cmd: Option<&str>,
) -> anyhow::Result<()>
where
    W: Write,
{
    // Control commands run without sandboxing too under this setting
    let permissions_start_only = config
        .boolean("Service", "PermissionsStartOnly")
        .unwrap_or(false);
    let mut profile_data_paths = Vec::new();
    // In execution order, with whether the command may not have run, or have run without any start command
    for (directive, optional) in [
        ("ExecCondition", true),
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
            writeln!(writer, "{directive}=")?;
        }
        if directive == "ExecStartPre" {
            // Remove the previous run's profile
            writeln!(
                writer,
                "{directive}={UNSANDBOXED_PREFIX}/usr/bin/env rm -f {profile_path:?}"
            )?;
        }
        if let Some(move_cmd) = move_cmd
            && directive == "ExecStartPost"
        {
            writeln!(writer, "{directive}={UNSANDBOXED_PREFIX}{move_cmd}")?;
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
            // A failing command would skip the merge
            let ignore_failure = directive == "ExecStopPost" && !prefixes.contains('-');
            // The prefixes apply to the command through `shh run`
            writeln!(
                writer,
                "{directive}={failure_prefix}{prefixes}{run_cmd} -p {profile}{argv0_arg}{forking_arg} -- {cmd}",
                failure_prefix = if ignore_failure { "-" } else { "" },
                argv0_arg = if argv0.is_some() { " --argv0" } else { "" },
                forking_arg = if forking && directive == "ExecStart" {
                    " --forking"
                } else {
                    ""
                },
            )?;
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
    let merged_path = format!("%t/{profile_data_dir}/profile");
    writeln!(
        writer,
        "ExecStopPost={merge_cmd} -o {merged_path} {paths}",
        paths = profile_data_paths.join(" ")
    )?;
    // Nothing to move for an instance started before its unit was profiled
    writeln!(
        writer,
        "ExecStopPost=-{UNSANDBOXED_PREFIX}/usr/bin/env mv {merged_path} {profile_path:?}"
    )?;
    Ok(())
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

    fn service_config(settings: &str) -> UnitConfig {
        let mut config = UnitConfig::default();
        config
            .add_file(format!("[Service]\n{settings}\n").as_bytes())
            .unwrap();
        config
    }

    #[test]
    fn write_runtime_directory_env_values() {
        const UNSET: &str = "Environment=RUNTIME_DIRECTORY=\nUnsetEnvironment=RUNTIME_DIRECTORY=\n";
        for (settings, expected) in [
            ("", UNSET),
            (
                "RuntimeDirectory=foo-x foo/bar foo.d foo b",
                "Environment=RUNTIME_DIRECTORY=%t/b:%t/foo:%t/foo/bar:%t/foo-x:%t/foo.d\n",
            ),
            (
                "RuntimeDirectory=zed::ro app:applink\nRuntimeDirectory=app/ sub//dir ./dot a/./b",
                "Environment=RUNTIME_DIRECTORY=%t/a/b:%t/app:%t/dot:%t/sub/dir:%t/zed\n",
            ),
            (
                "RuntimeDirectory=gone\nRuntimeDirectory=\nRuntimeDirectory=tp-%i other",
                "Environment=RUNTIME_DIRECTORY=%t/other:%t/tp-%i\n",
            ),
            (
                "RuntimeDirectory=/abs ../up a/../b private private/sub ./private . :link privatex good",
                "Environment=RUNTIME_DIRECTORY=%t/good:%t/privatex\n",
            ),
            ("RuntimeDirectory=/abs", UNSET),
            (
                "RuntimeDirectory=app\nEnvironment=A=1 \"RUNTIME_DIRECTORY=/own\"",
                "",
            ),
            ("Environment=B=2 'RUNTIME_DIRECTORY=/own'", ""),
            ("Environment=\"RUNTIME_DIRECTORY\"=/own", ""),
            ("Environment=RUNTIME_DIRECTORY=", ""),
            (
                "Environment=RUNTIME_DIRECTORY=/own\nEnvironment=\nEnvironment=XRUNTIME_DIRECTORY=1 \"A=RUNTIME_DIRECTORY=2\"",
                UNSET,
            ),
        ] {
            let mut fragment = Vec::new();
            write_runtime_directory_env(&mut fragment, &service_config(settings)).unwrap();
            assert_eq!(String::from_utf8(fragment).unwrap(), expected);
        }
    }

    #[test]
    fn write_runtime_directory_env_errors() {
        for settings in [
            "RuntimeDirectory=\"my app\"",
            "RuntimeDirectory='app'",
            "RuntimeDirectory=my\\x20app",
            "RuntimeDirectory=a\\:b",
            "RuntimeDirectory=app \"other",
            "Environment=A=1 \"B=2",
        ] {
            assert!(
                write_runtime_directory_env(&mut Vec::new(), &service_config(settings)).is_err()
            );
        }
    }

    #[test]
    fn write_profiling_exec_lines_directives() {
        for (permissions_start_only, marker, forking, forking_arg, move_line) in [
            ("yes", "+", false, "", ""),
            ("no", "", true, " --forking", "ExecStartPost=+MOVE\n"),
        ] {
            let move_cmd = forking.then_some("MOVE");
            let config = service_config(&format!(
                "PermissionsStartOnly={permissions_start_only}\n\
                 ExecStopPost=-/bin/i\nExecStopPost=+/bin/j\nExecStop=/bin/g ; +/bin/h\nExecReload=-/bin/f x\n\
                 ExecStartPost=/bin/e\nExecStart=@/bin/c label y\nExecStart=+/bin/d\n\
                 ExecStartPre=/bin/b\nExecCondition=/bin/a"
            ));
            let mut fragment = Vec::new();
            write_profiling_exec_lines(
                &mut fragment,
                &config,
                "RUN",
                "MERGE",
                "DIR",
                Path::new("/OUT/%n"),
                forking,
                move_cmd,
            )
            .unwrap();
            assert_eq!(
                String::from_utf8(fragment).unwrap(),
                format!(
                    "ExecCondition=\n\
                     ExecCondition=RUN -p %t/DIR/001 -- /bin/a\n\
                     ExecStartPre=\n\
                     ExecStartPre=+/usr/bin/env rm -f \"/OUT/%n\"\n\
                     ExecStartPre=RUN -p %t/DIR/002 -- /bin/b\n\
                     ExecStart=\n\
                     ExecStart=RUN -p %t/DIR/003 --argv0{forking_arg} -- /bin/c label y\n\
                     ExecStart=+RUN -p %t/DIR/004{forking_arg} -- /bin/d\n\
                     ExecStartPost=\n\
                     {move_line}\
                     ExecStartPost=RUN -p %t/DIR/005 -- /bin/e\n\
                     ExecReload=\n\
                     ExecReload=-RUN -p %t/DIR/006 -- /bin/f x\n\
                     ExecStop=\n\
                     ExecStop=RUN -p %t/DIR/007 -- /bin/g\n\
                     ExecStop=+RUN -p %t/DIR/008 -- /bin/h\n\
                     ExecStopPost=\n\
                     ExecStopPost=-RUN -p %t/DIR/009 -- /bin/i\n\
                     ExecStopPost=-+RUN -p %t/DIR/010 -- /bin/j\n\
                     ExecStopPost=MERGE -o %t/DIR/profile {marker}?%t/DIR/001 {marker}%t/DIR/002 %t/DIR/003 \
                     +%t/DIR/004 {marker}%t/DIR/005 {marker}?%t/DIR/006 {marker}?%t/DIR/007 +?%t/DIR/008 \
                     {marker}?%t/DIR/009 +?%t/DIR/010\n\
                     ExecStopPost=-+/usr/bin/env mv %t/DIR/profile \"/OUT/%n\"\n"
                )
            );
        }
    }
}
