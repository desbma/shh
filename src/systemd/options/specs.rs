//! Systemd options specs

// Last updated for systemd v257

use std::{
    collections::HashSet,
    fs, iter,
    path::{Path, PathBuf},
    sync::LazyLock,
};

use itertools::Itertools as _;

use crate::{
    cl::HardeningMode,
    summarize::{
        NetworkActivity, NetworkActivityKind, ProgramAction, SetSpecifier, SocketFamily,
        SocketProtocol, split_last_command,
    },
    systemd::{
        ListOptionValue, OptionDescription,
        options::{
            DeniableAction, DenySyscalls, EmptyPathDescription, ListMode, MountedSubtree,
            OptionContext, OptionEffect, OptionUpdater, OptionValue, OptionValueDescription,
            OptionValueEffect, OptionWithValue, PathDescription, PathMount, SYSCALL_CLASSES,
            action_path_exception, common_ancestor, path_merge::drop_descendant_paths,
        },
    },
};

/// Pattern of files setting parameters of a clock, or the clock offsets of a time namespace
const CLOCK_CONTROL_FILE_PATTERN: &str = concat!(
    "(?-u)^(?:/proc/[0-9]+/timens_offsets",
    "|/sys/devices/(?:.+/)?ptp/ptp[0-9]+/pps_enable",
    "|/sys/kernel/time/aux_clocks/[0-9]+/aux_clock_enable)$",
);

/// Return the effects of removing `CAP_SYS_TIME` from the bounding set
fn cap_sys_time_effects() -> Vec<OptionValueEffect> {
    vec![
        OptionValueEffect::DenySyscalls(DenySyscalls::Class("clock")),
        OptionValueEffect::DenySyscalls(DenySyscalls::Single("stime")),
        OptionValueEffect::DenyAction(DeniableAction::ControlClock),
        OptionValueEffect::DenyAction(DeniableAction::Write(PathDescription::pattern(
            CLOCK_CONTROL_FILE_PATTERN,
        ))),
    ]
}

/// Systemd option specification
pub(crate) trait OptionSpec: Sync {
    /// Builds the option description for this option
    fn build(&'static self, ctx: &OptionContext<'_>) -> OptionDescription;

    /// Returns true if this option should be enabled for the given context
    fn enabled_if(&self, _ctx: &OptionContext<'_>) -> bool {
        // Default to always enabled
        true
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectSystem=
struct ProtectSystem;

impl OptionSpec for ProtectSystem {
    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let yes_paths = [
            "/usr/", "/boot/", "/efi/", "/lib/", "/lib64/", "/bin/", "/sbin/",
        ]
        .map(|p| ctx.mount_path(p));
        // A path below another one gets no mount of its own
        let mut protect_system_yes_nowrite: Vec<_> = drop_descendant_paths(&yes_paths)
            .into_iter()
            .map(|p| OptionValueEffect::ReadOnlyMount(MountedSubtree::base(p)))
            .collect();
        protect_system_yes_nowrite.push(OptionValueEffect::DenyAction(
            DeniableAction::HostMountNamespace,
        ));
        let mut protect_system_full_nowrite = protect_system_yes_nowrite.clone();
        protect_system_full_nowrite.push(OptionValueEffect::ReadOnlyMount(MountedSubtree::base(
            ctx.mount_path("/etc/"),
        )));
        OptionDescription {
            name: "ProtectSystem",
            possible_values: vec![
                OptionValueDescription {
                    value: OptionValue::Boolean(true),
                    desc: OptionEffect::Simple(OptionValueEffect::Multiple(
                        protect_system_yes_nowrite,
                    )),
                },
                OptionValueDescription {
                    value: OptionValue::String("full".to_owned()),
                    desc: OptionEffect::Simple(OptionValueEffect::Multiple(
                        protect_system_full_nowrite,
                    )),
                },
                OptionValueDescription {
                    value: OptionValue::String("strict".to_owned()),
                    desc: OptionEffect::Simple(OptionValueEffect::Multiple(vec![
                        // Kernel API file systems and home directories stay writable, each on its own mount
                        OptionValueEffect::ReadOnlyMount(MountedSubtree {
                            base: "/".into(),
                            exceptions: [
                                "/dev/",
                                "/proc/",
                                "/sys/",
                                "/home/",
                                "/root/",
                                "/run/user/",
                            ]
                            .into_iter()
                            .map(|p| ctx.mount_path(p))
                            .collect(),
                        }),
                        OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                    ])),
                },
            ],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectHome=
struct ProtectHome;

impl OptionSpec for ProtectHome {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let home_paths = ["/home/", "/root/", "/run/user/"].map(|p| ctx.mount_path(p));
        OptionDescription {
            name: "ProtectHome",
            possible_values: vec![
                OptionValueDescription {
                    value: OptionValue::String("read-only".to_owned()),
                    desc: OptionEffect::Simple(OptionValueEffect::Multiple(
                        home_paths
                            .iter()
                            .map(|p| OptionValueEffect::ReadOnlyMount(MountedSubtree::base(p)))
                            .chain(iter::once(OptionValueEffect::DenyAction(
                                DeniableAction::HostMountNamespace,
                            )))
                            .collect(),
                    )),
                },
                OptionValueDescription {
                    value: OptionValue::String("tmpfs".to_owned()),
                    desc: OptionEffect::Simple(OptionValueEffect::Multiple(
                        home_paths
                            .iter()
                            .map(|p| {
                                OptionValueEffect::EmptyMount(EmptyPathDescription::base_ro(p))
                            })
                            .chain(iter::once(OptionValueEffect::DenyAction(
                                DeniableAction::HostMountNamespace,
                            )))
                            .collect(),
                    )),
                },
                OptionValueDescription {
                    value: OptionValue::Boolean(true),
                    desc: OptionEffect::Simple(OptionValueEffect::Multiple(
                        home_paths
                            .iter()
                            .map(|p| OptionValueEffect::HiddenMount(MountedSubtree::base(p)))
                            .chain(iter::once(OptionValueEffect::DenyAction(
                                DeniableAction::HostMountNamespace,
                            )))
                            .collect(),
                    )),
                },
            ],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#PrivateTmp=
struct PrivateTmp;

impl OptionSpec for PrivateTmp {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let tmp_paths = ["/tmp", "/var/tmp"].map(|p| ctx.mount_path(p));
        // `true` binds one host directory for every command of the service
        let mut possible_values = vec![OptionValueDescription {
            value: OptionValue::Boolean(true),
            desc: OptionEffect::Simple(OptionValueEffect::Multiple(
                tmp_paths
                    .iter()
                    .map(|p| {
                        OptionValueEffect::EmptyMount(EmptyPathDescription {
                            shared: true,
                            ..EmptyPathDescription::base(p)
                        })
                    })
                    .chain(iter::once(OptionValueEffect::DenyAction(
                        DeniableAction::HostMountNamespace,
                    )))
                    .collect(),
            )),
        }];
        if ctx.systemd_min_version(257, 0) {
            // `disconnected` mounts a tmpfs for each command
            possible_values.push(OptionValueDescription {
                value: OptionValue::String("disconnected".into()),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(
                    tmp_paths
                        .iter()
                        .map(|p| OptionValueEffect::EmptyMount(EmptyPathDescription::base(p)))
                        .chain(iter::once(OptionValueEffect::DenyAction(
                            DeniableAction::HostMountNamespace,
                        )))
                        .collect(),
                )),
            });
        }
        OptionDescription {
            name: "PrivateTmp",
            possible_values,
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#PrivateDevices=
struct PrivateDevices;

impl OptionSpec for PrivateDevices {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        let host_mounts =
            ["pts/", "shm/", "mqueue/", "hugepages/"].map(|p| PathBuf::from("/dev/").join(p));
        OptionDescription {
            name: "PrivateDevices",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::Boolean(true),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(vec![
                    // https://github.com/systemd/systemd/blob/v254/src/core/namespace.c#L912
                    OptionValueEffect::HiddenMount(MountedSubtree {
                        base: "/dev/".into(),
                        exceptions: [
                            "null", "zero", "full", "random", "urandom", "tty", "ptmx", "log",
                        ]
                        .iter()
                        .map(|p| PathBuf::from("/dev/").join(p))
                        .chain(host_mounts.clone())
                        .collect(),
                    }),
                    // The new /dev is read only, unlike the host mounts kept below it
                    OptionValueEffect::ReadOnlyMount(MountedSubtree {
                        base: "/dev/".into(),
                        exceptions: host_mounts.into(),
                    }),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Class("raw-io")),
                    OptionValueEffect::DenyAction(DeniableAction::MknodSpecial),
                    OptionValueEffect::NoExecMount(MountedSubtree::base("/dev")),
                    OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                ])),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#PrivateMounts=
struct PrivateMounts;

impl OptionSpec for PrivateMounts {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "PrivateMounts",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::Boolean(true),
                desc: OptionEffect::Simple(OptionValueEffect::DenyAction(
                    DeniableAction::HostMountNamespace,
                )),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectKernelTunables=
struct ProtectKernelTunables;

impl OptionSpec for ProtectKernelTunables {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "ProtectKernelTunables",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::Boolean(true),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(
                    // https://github.com/systemd/systemd/blob/v254/src/core/namespace.c#L113
                    [
                        "acpi/",
                        "apm",
                        "asound/",
                        "bus/",
                        "fs/",
                        "irq/",
                        "latency_stats",
                        "mtrr",
                        "scsi/",
                        "sys/",
                        "sysrq-trigger",
                        "timer_stats",
                    ]
                    .iter()
                    .map(|p| {
                        OptionValueEffect::ReadOnlyMount(MountedSubtree {
                            base: PathBuf::from("/proc/").join(p),
                            exceptions: vec![],
                        })
                    })
                    .chain(["kallsyms", "kcore"].iter().map(|p| {
                        OptionValueEffect::HiddenMount(MountedSubtree {
                            base: PathBuf::from("/proc/").join(p),
                            exceptions: vec![],
                        })
                    }))
                    .chain(
                        // https://github.com/systemd/systemd/blob/v254/src/core/namespace.c#L130
                        iter::once(OptionValueEffect::ReadOnlyMount(MountedSubtree::base(
                            "/sys",
                        ))),
                    )
                    .chain(iter::once(OptionValueEffect::DenyAction(
                        DeniableAction::HostMountNamespace,
                    )))
                    .collect(),
                )),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectKernelModules=
struct ProtectKernelModules;

impl OptionSpec for ProtectKernelModules {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces() && !ctx.container_unit()
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "ProtectKernelModules",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::Boolean(true),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(vec![
                    // https://github.com/systemd/systemd/blob/v254/src/core/namespace.c#L140
                    OptionValueEffect::HiddenMount(MountedSubtree::base(
                        ctx.mount_path("/lib/modules/"),
                    )),
                    OptionValueEffect::HiddenMount(MountedSubtree::base(
                        ctx.mount_path("/usr/lib/modules/"),
                    )),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Class("module")),
                    OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                ])),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectKernelLogs=
struct ProtectKernelLogs;

impl OptionSpec for ProtectKernelLogs {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces() && !ctx.container_unit()
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "ProtectKernelLogs",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::Boolean(true),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(vec![
                    // https://github.com/systemd/systemd/blob/v254/src/core/namespace.c#L148
                    OptionValueEffect::HiddenMount(MountedSubtree::base("/proc/kmsg")),
                    OptionValueEffect::HiddenMount(MountedSubtree::base("/dev/kmsg")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("syslog")),
                    // TODO figure out about this one, systemd doc says it doesn't but tests seem to say otherwise?
                    OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                ])),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectControlGroups=
struct ProtectControlGroups;

impl OptionSpec for ProtectControlGroups {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.is_system_instance()
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        // TODO private/strip
        OptionDescription {
            name: "ProtectControlGroups",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::Boolean(true),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(vec![
                    OptionValueEffect::ReadOnlyMount(MountedSubtree::base("/sys/fs/cgroup/")),
                    OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                ])),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectProc=
// https://github.com/systemd/systemd/blob/v247/NEWS#L342
// https://github.com/systemd/systemd/commit/4e39995371738b04d98d27b0d34ea8fe09ec9fab
// https://docs.kernel.org/filesystems/proc.html#mount-options
struct ProtectProc;

impl OptionSpec for ProtectProc {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.is_system_instance()
            && ctx.systemd_min_version(247, 0)
            && ctx.kernel_min_version(5, 8, 0)
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "ProtectProc",
            // Since we have no easy & reliable (race free) way to know which process belongs to
            // which user, only support the most restrictive option
            possible_values: vec![OptionValueDescription {
                value: OptionValue::String("ptraceable".to_owned()),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(vec![
                    // The procfs mount hides these entries, mounting nothing over them
                    OptionValueEffect::DenyAction(DeniableAction::PathAnyAccess(
                        PathDescription::pattern("^/proc/[0-9]+(/|$)"),
                    )),
                    OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                ])),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProcSubset=
struct ProcSubset;

impl OptionSpec for ProcSubset {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.is_system_instance()
            && ctx.systemd_min_version(247, 0)
            && ctx.kernel_min_version(5, 8, 0)
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "ProcSubset",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::String("pid".to_owned()),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(vec![
                    // The procfs mount hides these entries, mounting nothing over them
                    OptionValueEffect::DenyAction(DeniableAction::PathAnyAccess(
                        PathDescription::pattern("^/proc/[^/]*[^0-9/]+[^/]*"),
                    )),
                    OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                ])),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#LockPersonality=
struct LockPersonality;

impl OptionSpec for LockPersonality {
    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "LockPersonality",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::Boolean(true),
                // In practice, the option allows the call if the default personality is set, but we don't
                // need to model that level of precision.
                // The "deny" model prevents false positives
                desc: OptionEffect::Simple(OptionValueEffect::DenySyscalls(DenySyscalls::Single(
                    "personality",
                ))),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#RestrictRealtime=
struct RestrictRealtime;

impl OptionSpec for RestrictRealtime {
    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "RestrictRealtime",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::Boolean(true),
                desc: OptionEffect::Simple(OptionValueEffect::DenyAction(
                    DeniableAction::SetRealtimeScheduler,
                )),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectClock=
struct ProtectClock;

impl OptionSpec for ProtectClock {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces() && !ctx.container_unit()
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        let mut effects = cap_sys_time_effects();
        // See handling of CAP_WAKE_ALARM
        effects.push(OptionValueEffect::DenyAction(DeniableAction::SetAlarm));
        OptionDescription {
            name: "ProtectClock",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::Boolean(true),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(effects)),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#MemoryDenyWriteExecute=
// https://github.com/systemd/systemd/blob/v254/src/shared/seccomp-util.c#L1721
struct MemoryDenyWriteExecute;

impl OptionSpec for MemoryDenyWriteExecute {
    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "MemoryDenyWriteExecute",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::Boolean(true),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenyAction(DeniableAction::MakeMemoryExecutable),
                    OptionValueEffect::DenyAction(DeniableAction::WriteExecuteMemoryMapping),
                ])),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#SystemCallArchitectures=
//
// This is actually very safe to enable, but since we don't currently support checking for its
// compatibility during profiling, only enable it in aggressive mode
struct SystemCallArchitectures;

impl OptionSpec for SystemCallArchitectures {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        matches!(ctx.hardening_opts.mode, HardeningMode::Aggressive)
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "SystemCallArchitectures",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::String("native".to_owned()),
                desc: OptionEffect::None,
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#ReadWritePaths=
#[derive(Debug)]
struct ReadOnlyPaths;

impl OptionSpec for ReadOnlyPaths {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces() && ctx.hardening_opts.filesystem_whitelisting
    }

    fn build(&'static self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "ReadOnlyPaths",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::path_list(
                    vec!["/".to_owned()],
                    ListMode::BlackList,
                    PathMount::ReadOnly,
                ),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(vec![
                    OptionValueEffect::ReadOnlyMount(MountedSubtree::base("/")),
                    OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                ])),
            }],
            updater: Some(self),
        }
    }
}

impl OptionUpdater for ReadOnlyPaths {
    fn effect(
        &self,
        cur_effect: &OptionValueEffect,
        action: &ProgramAction,
        _prev_actions: &[ProgramAction],
    ) -> Option<OptionValueEffect> {
        let action_path = match action {
            ProgramAction::Write(action_path) | ProgramAction::SetAttributes(action_path) => {
                action_path_exception(action_path.to_owned())
            }
            ProgramAction::Create(action_path)
            | ProgramAction::Remove(action_path)
            | ProgramAction::RequireNoMountWithin(action_path) => action_path.parent()?.to_owned(),
            ProgramAction::RemoveAbsentFrom(dir) => dir.to_owned(),
            ProgramAction::RequireSameMount(path1, path2) => common_ancestor(path1, path2)?,
            _ => return None,
        };
        match cur_effect {
            OptionValueEffect::ReadOnlyMount(MountedSubtree { base, exceptions })
                if action_path != Path::new("/") =>
            {
                // Exceptions below the new one are redundant
                let mut new_exceptions = exceptions.clone();
                new_exceptions.retain(|e| !e.starts_with(&action_path));
                new_exceptions.push(action_path);
                Some(OptionValueEffect::ReadOnlyMount(MountedSubtree {
                    base: base.to_owned(),
                    exceptions: new_exceptions,
                }))
            }
            _ => None,
        }
    }

    fn options(&self, effect: &OptionValueEffect) -> Vec<OptionWithValue<&'static str>> {
        match effect {
            OptionValueEffect::ReadOnlyMount(MountedSubtree { base, exceptions }) => {
                vec![
                    OptionWithValue {
                        name: "ReadOnlyPaths",
                        #[expect(clippy::unwrap_used)] // path is from our option, so unicode safe
                        value: OptionValue::path_list(
                            vec![base.to_str().unwrap().to_owned()],
                            ListMode::BlackList,
                            PathMount::ReadOnly,
                        ),
                    },
                    OptionWithValue {
                        name: "ReadWritePaths",
                        value: OptionValue::path_list(
                            drop_descendant_paths(exceptions)
                                .iter()
                                .filter_map(|p| p.to_str().map(ToOwned::to_owned))
                                .collect(),
                            ListMode::WhiteList,
                            PathMount::Writable,
                        ),
                    },
                ]
            }
            OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace) => {
                vec![OptionWithValue {
                    name: "PrivateMounts",
                    value: OptionValue::Boolean(true),
                }]
            }
            _ => unreachable!(),
        }
    }

    fn dynamic_option_names(&self) -> &[&str] {
        &["PrivateMounts", "ReadOnlyPaths", "ReadWritePaths"]
    }
}

// https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#ReadWritePaths=
#[derive(Debug)]
struct InaccessiblePaths;

impl OptionSpec for InaccessiblePaths {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces() && ctx.hardening_opts.filesystem_whitelisting
    }

    fn build(&'static self, _ctx: &OptionContext<'_>) -> OptionDescription {
        let mut possible_values = vec![OptionValueDescription {
            value: OptionValue::path_list(
                vec!["/".to_owned()],
                ListMode::BlackList,
                PathMount::Other,
            ),
            desc: OptionEffect::Simple(OptionValueEffect::Multiple(vec![
                OptionValueEffect::HiddenMount(MountedSubtree::base("/")),
                OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
            ])),
        }];
        // To avoid InaccessiblePaths being completely disabled simply because of the equivalent of 'ls /',
        // we set another option value for each dir directly under /
        let base_paths: Option<Vec<String>> = fs::read_dir("/")
            .ok()
            .and_then(|i| i.collect::<Result<Vec<_>, _>>().ok())
            .and_then(|v| {
                // Don't make those inaccessible, systemd won't be able to start anything
                let excluded_run_dirs = [Path::new("/run"), Path::new("/proc")];
                v.into_iter()
                    .filter(|e| !excluded_run_dirs.contains(&e.path().as_ref()))
                    // systemd follows symlinks when applying option, so exclude them
                    .filter(|e| e.file_type().is_ok_and(|t| !t.is_symlink()))
                    .map(|e| e.path().to_str().map(ToOwned::to_owned))
                    .collect()
            })
            .map(|mut v: Vec<_>| {
                v.sort_unstable();
                v
            });
        if let Some(base_paths) = base_paths {
            possible_values.insert(
                0,
                OptionValueDescription {
                    value: OptionValue::path_list(
                        base_paths.clone(),
                        ListMode::BlackList,
                        PathMount::Other,
                    ),
                    desc: OptionEffect::Cumulative(
                        base_paths
                            .iter()
                            .map(|p| {
                                OptionValueEffect::Multiple(vec![
                                    OptionValueEffect::HiddenMount(MountedSubtree::base(p)),
                                    OptionValueEffect::DenyAction(
                                        DeniableAction::HostMountNamespace,
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                },
            );
        }
        OptionDescription {
            name: "InaccessiblePaths",
            possible_values,
            updater: Some(self),
        }
    }
}

impl OptionUpdater for InaccessiblePaths {
    fn effect(
        &self,
        cur_effect: &OptionValueEffect,
        action: &ProgramAction,
        prev_actions: &[ProgramAction],
    ) -> Option<OptionValueEffect> {
        let (action_path, action_ro) = match action {
            ProgramAction::Read(action_path)
            | ProgramAction::WriteSpecial(action_path)
            | ProgramAction::Exec(action_path) => (action_path.to_owned(), true),
            ProgramAction::Write(action_path) | ProgramAction::SetAttributes(action_path) => {
                (action_path.to_owned(), false)
            }
            ProgramAction::Create(action_path)
            | ProgramAction::Remove(action_path)
            | ProgramAction::RequireNoMountWithin(action_path) => {
                (action_path.parent().map(Path::to_path_buf)?, false)
            }
            ProgramAction::RemoveAbsentFrom(dir) => (dir.to_owned(), false),
            ProgramAction::RequireSameMount(path1, path2) => {
                (common_ancestor(path1, path2)?, false)
            }
            _ => return None,
        };
        let mut empty_paths = match cur_effect {
            OptionValueEffect::HiddenMount(MountedSubtree { base, exceptions }) => {
                // This will be reached only when first transforming an initial InaccessiblePaths option (HiddenMount) into
                // less restrictive EmptyMount + exceptions
                assert!(exceptions.is_empty());
                EmptyPathDescription::base_ro(base)
            }
            OptionValueEffect::EmptyMount(empty_paths) => empty_paths.to_owned(),
            _ => return None,
        };
        let new_exception_path = action_path_exception(action_path);
        // An entry an earlier command created on its own empty base has no host entry to mount; only a writable
        // base holds such entries
        if !empty_paths.base_ro
            && split_last_command(prev_actions).0.iter().any(|a| {
                matches!(a, ProgramAction::Create(p)
                    if new_exception_path.starts_with(p) && empty_paths.covers_for_read(p))
            })
        {
            return None;
        }
        if matches!(cur_effect, OptionValueEffect::EmptyMount(_))
            && matches!(action, ProgramAction::Create(_))
            && new_exception_path == empty_paths.base
        {
            empty_paths.base_ro = false;
        } else {
            if empty_paths.base.starts_with(&new_exception_path) {
                return None;
            }
            if action_ro {
                empty_paths.exceptions_ro.push(new_exception_path);
            } else {
                // Exceptions below the new one are redundant
                empty_paths
                    .exceptions_rw
                    .retain(|e| !e.starts_with(&new_exception_path));
                empty_paths.exceptions_rw.push(new_exception_path);
            }
        }
        // Remove the read-only exceptions at or below a writable one
        empty_paths.exceptions_ro.retain(|ero| {
            !empty_paths
                .exceptions_rw
                .iter()
                .any(|erw| ero.starts_with(erw))
        });
        Some(OptionValueEffect::EmptyMount(empty_paths))
    }

    fn options(&self, effect: &OptionValueEffect) -> Vec<OptionWithValue<&'static str>> {
        match effect {
            OptionValueEffect::EmptyMount(EmptyPathDescription {
                base,
                base_ro,
                exceptions_ro,
                exceptions_rw,
                ..
            }) => {
                // TemporayFileSystem nullifies ReadOnlyPaths, so we must apply read only restrictions here too
                let mut new_opts = Vec::with_capacity(3);
                new_opts.push(OptionWithValue {
                    name: "TemporaryFileSystem",
                    value: OptionValue::List(Box::new(ListOptionValue {
                                #[expect(clippy::unwrap_used)]  // path is from our option, so unicode safe
                                values: vec![base.to_str().unwrap().to_owned()],
                                value_if_empty: None,
                                option_prefix: "",
                                elem_prefix: "",
                                elem_suffix: if *base_ro { ":ro" } else { "" },
                                repeat_option: false,
                                mode: ListMode::BlackList,
                                paths: Some(if *base_ro { PathMount::ReadOnly } else { PathMount::Writable }),
                            })),
                });
                for (name, paths, mount) in [
                    ("BindReadOnlyPaths", exceptions_ro, PathMount::ReadOnly),
                    ("BindPaths", exceptions_rw, PathMount::Writable),
                ] {
                    let values: Vec<_> = drop_descendant_paths(paths)
                        .into_iter()
                        .filter_map(|p| p.to_str().map(ToOwned::to_owned))
                        .collect();
                    if !values.is_empty() {
                        new_opts.push(OptionWithValue {
                            name,
                            value: OptionValue::path_list(values, ListMode::WhiteList, mount),
                        });
                    }
                }
                new_opts
            }
            OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace) => {
                vec![OptionWithValue {
                    name: "PrivateMounts",
                    value: OptionValue::Boolean(true),
                }]
            }
            #[expect(clippy::unwrap_used)]
            OptionValueEffect::HiddenMount(MountedSubtree { base, exceptions }) => {
                assert!(exceptions.is_empty());
                vec![OptionWithValue {
                    name: "InaccessiblePaths",
                    value: OptionValue::path_list(
                        vec![base.to_str().unwrap().to_owned()],
                        ListMode::BlackList,
                        PathMount::Other,
                    ),
                }]
            }
            _ => unreachable!(),
        }
    }

    fn dynamic_option_names(&self) -> &[&str] {
        &[
            "PrivateMounts",
            "TemporaryFileSystem",
            "BindReadOnlyPaths",
            "BindPaths",
        ]
    }
}

// https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#ReadWritePaths=
#[derive(Debug)]
struct NoExecPaths;

impl OptionSpec for NoExecPaths {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces() && ctx.hardening_opts.filesystem_whitelisting
    }

    fn build(&'static self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "NoExecPaths",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::path_list(
                    vec!["/".to_owned()],
                    ListMode::BlackList,
                    PathMount::Other,
                ),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(vec![
                    OptionValueEffect::NoExecMount(MountedSubtree::base("/")),
                    OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                ])),
            }],
            updater: Some(self),
        }
    }
}

impl OptionUpdater for NoExecPaths {
    fn effect(
        &self,
        cur_effect: &OptionValueEffect,
        action: &ProgramAction,
        _prev_actions: &[ProgramAction],
    ) -> Option<OptionValueEffect> {
        let action_path = match action {
            ProgramAction::Exec(action_path) => action_path.to_owned(),
            ProgramAction::RequireNoMountWithin(action_path) => action_path.parent()?.to_owned(),
            ProgramAction::RequireSameMount(path1, path2) => common_ancestor(path1, path2)?,
            _ => return None,
        };
        match cur_effect {
            OptionValueEffect::NoExecMount(MountedSubtree { base, exceptions })
                if action_path != Path::new("/") =>
            {
                // Exceptions below the new one are redundant
                let mut new_exceptions = exceptions.clone();
                new_exceptions.retain(|e| !e.starts_with(&action_path));
                new_exceptions.push(action_path);
                Some(OptionValueEffect::NoExecMount(MountedSubtree {
                    base: base.to_owned(),
                    exceptions: new_exceptions,
                }))
            }
            _ => None,
        }
    }

    fn options(&self, effect: &OptionValueEffect) -> Vec<OptionWithValue<&'static str>> {
        match effect {
            OptionValueEffect::NoExecMount(MountedSubtree { base, exceptions }) => {
                vec![
                    OptionWithValue {
                        name: "NoExecPaths",
                        #[expect(clippy::unwrap_used)] // path is from our option, so unicode safe
                        value: OptionValue::path_list(
                            vec![base.to_str().unwrap().to_owned()],
                            ListMode::BlackList,
                            PathMount::Other,
                        ),
                    },
                    OptionWithValue {
                        name: "ExecPaths",
                        value: OptionValue::path_list(
                            drop_descendant_paths(exceptions)
                                .iter()
                                .filter_map(|p| p.to_str().map(ToOwned::to_owned))
                                .collect(),
                            ListMode::WhiteList,
                            PathMount::Other,
                        ),
                    },
                ]
            }
            OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace) => {
                vec![OptionWithValue {
                    name: "PrivateMounts",
                    value: OptionValue::Boolean(true),
                }]
            }
            _ => unreachable!(),
        }
    }

    fn dynamic_option_names(&self) -> &[&str] {
        &["NoExecPaths", "PrivateMounts", "ExecPaths"]
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#RestrictAddressFamilies=
struct RestrictAddressFamilies;

impl OptionSpec for RestrictAddressFamilies {
    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "RestrictAddressFamilies",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::List(Box::new(ListOptionValue {
                    values: ADDRESS_FAMILIES.iter().map(|s| (*s).to_owned()).collect(),
                    value_if_empty: Some("none"),
                    option_prefix: "",
                    elem_prefix: "",
                    elem_suffix: "",
                    repeat_option: false,
                    mode: ListMode::WhiteList,
                    paths: None,
                })),
                desc: OptionEffect::Cumulative(
                    ADDRESS_FAMILIES
                        .iter()
                        .map(|af| {
                            let Ok(af) = af.parse();
                            OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(
                                NetworkActivity {
                                    af: SetSpecifier::One(af),
                                    proto: SetSpecifier::All,
                                    kind: SetSpecifier::All,
                                    local_port: SetSpecifier::All,
                                    address: SetSpecifier::All,
                                }
                                .into(),
                            ))
                        })
                        .collect(),
                ),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#PrivateNetwork=
struct PrivateNetwork;

impl OptionSpec for PrivateNetwork {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        // May break a service using a socket file descriptor passed from another process: rare, but possible,
        // so only in aggressive mode
        ctx.can_use_namespaces() && matches!(ctx.hardening_opts.mode, HardeningMode::Aggressive)
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "PrivateNetwork",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::Boolean(true),
                desc: OptionEffect::Simple(OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(
                        NetworkActivity {
                            af: SetSpecifier::All,
                            proto: SetSpecifier::All,
                            kind: SetSpecifier::All,
                            local_port: SetSpecifier::All,
                            address: SetSpecifier::All,
                        }
                        .into(),
                    )),
                    // Implies a mount namespace unless PrivateMounts=false
                    // https://github.com/systemd/systemd/blob/v257/src/core/execute.c#L306
                    OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                ])),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.resource-control.html#SocketBindAllow=bind-rule
#[derive(Debug)]
struct SocketBindDeny;

/// Address families of bind rules, with their names
const BIND_RULE_FAMILIES: [(SocketFamily, &str); 2] =
    [(SocketFamily::Ipv4, "ipv4"), (SocketFamily::Ipv6, "ipv6")];

/// Transport protocols of bind rules, with their names
const BIND_RULE_PROTOCOLS: [(SocketProtocol, &str); 2] =
    [(SocketProtocol::Tcp, "tcp"), (SocketProtocol::Udp, "udp")];

impl OptionSpec for SocketBindDeny {
    fn build(&'static self, ctx: &OptionContext<'_>) -> OptionDescription {
        let deny_binds: Vec<_> = BIND_RULE_FAMILIES
            .into_iter()
            .cartesian_product(BIND_RULE_PROTOCOLS)
            .collect();
        OptionDescription {
            name: "SocketBindDeny",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::List(Box::new(ListOptionValue {
                    values: deny_binds
                        .iter()
                        .map(|((_, af), (_, proto))| format!("{af}:{proto}"))
                        .collect(),
                    value_if_empty: None,
                    option_prefix: "",
                    elem_prefix: "",
                    elem_suffix: "",
                    repeat_option: true,
                    mode: ListMode::BlackList,
                    paths: None,
                })),
                desc: OptionEffect::Cumulative(
                    deny_binds
                        .into_iter()
                        .map(|((af, _), (proto, _))| {
                            OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(
                                NetworkActivity {
                                    af: SetSpecifier::One(af),
                                    proto: SetSpecifier::One(proto),
                                    kind: SetSpecifier::One(NetworkActivityKind::Bind),
                                    local_port: SetSpecifier::All,
                                    address: SetSpecifier::All,
                                }
                                .into(),
                            ))
                        })
                        .collect(),
                ),
            }],
            updater: ctx.hardening_opts.network_firewalling.then_some(self),
        }
    }
}

impl OptionUpdater for SocketBindDeny {
    fn effect(
        &self,
        cur_effect: &OptionValueEffect,
        action: &ProgramAction,
        _prev_actions: &[ProgramAction],
    ) -> Option<OptionValueEffect> {
        let OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(effect_na)) = cur_effect
        else {
            return None;
        };
        let local_port = if let ProgramAction::NetworkActivity(na) = action {
            if let SetSpecifier::One(local_port) = &na.as_ref().local_port {
                local_port
            } else {
                return None;
            }
        } else {
            return None;
        };
        let mut new_eff_local_port = effect_na.local_port.clone();
        new_eff_local_port.remove(local_port);
        Some(OptionValueEffect::DenyAction(
            DeniableAction::NetworkActivity(
                NetworkActivity {
                    af: effect_na.af.clone(),
                    proto: effect_na.proto.clone(),
                    kind: effect_na.kind.clone(),
                    local_port: new_eff_local_port,
                    address: effect_na.address.clone(),
                }
                .into(),
            ),
        ))
    }

    fn options(&self, effect: &OptionValueEffect) -> Vec<OptionWithValue<&'static str>> {
        let (af, proto, local_port) =
            if let OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(na)) = effect {
                if let NetworkActivity {
                    af: SetSpecifier::One(af),
                    proto: SetSpecifier::One(proto),
                    local_port,
                    ..
                } = na.as_ref()
                {
                    (af, proto, local_port)
                } else {
                    unreachable!()
                }
            } else {
                unreachable!();
            };
        let Some((_, af)) = BIND_RULE_FAMILIES.iter().find(|(f, _)| f == af) else {
            unreachable!()
        };
        let Some((_, proto)) = BIND_RULE_PROTOCOLS.iter().find(|(p, _)| p == proto) else {
            unreachable!()
        };
        let port_exceptions = local_port.excluded_elements();
        let mut opts = Vec::with_capacity(1 + port_exceptions.len());
        opts.push(OptionWithValue {
            name: "SocketBindDeny",
            value: OptionValue::String(format!("{af}:{proto}")),
        });
        opts.extend(
            port_exceptions
                .iter()
                .map(|port_exception| OptionWithValue {
                    name: "SocketBindAllow",
                    value: OptionValue::String(format!("{af}:{proto}:{port_exception}")),
                }),
        );
        opts
    }

    fn dynamic_option_names(&self) -> &[&str] {
        &["SocketBindDeny"]
    }
}

// https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html#IPAddressAllow=ADDRESS%5B/PREFIXLENGTH%5D%E2%80%A6
#[derive(Debug)]
struct IpAddressDeny;

impl OptionSpec for IpAddressDeny {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.hardening_opts.network_firewalling
    }

    fn build(&'static self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "IPAddressDeny",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::String("any".into()),
                desc: OptionEffect::Simple(OptionValueEffect::DenyAction(
                    DeniableAction::NetworkActivity(
                        NetworkActivity {
                            af: SetSpecifier::Some(vec![SocketFamily::Ipv4, SocketFamily::Ipv6]),
                            proto: SetSpecifier::All,
                            kind: SetSpecifier::Some(NetworkActivityKind::ADDRESSED.to_vec()),
                            local_port: SetSpecifier::All,
                            address: SetSpecifier::All,
                        }
                        .into(),
                    ),
                )),
            }],
            updater: Some(self),
        }
    }
}

impl OptionUpdater for IpAddressDeny {
    fn effect(
        &self,
        cur_effect: &OptionValueEffect,
        action: &ProgramAction,
        _prev_actions: &[ProgramAction],
    ) -> Option<OptionValueEffect> {
        let OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(effect_na)) = cur_effect
        else {
            return None;
        };
        let action_addr = if let ProgramAction::NetworkActivity(na) = action {
            if let NetworkActivity {
                address: SetSpecifier::One(action_addr),
                ..
            } = na.as_ref()
            {
                action_addr
            } else {
                return None;
            }
        } else {
            return None;
        };
        // Unspecified addresses (:: or 0.0.0.0) mean "all interfaces" in bind(),
        // so IPAddressDeny cannot be applied
        if action_addr.is_unspecified() {
            return None;
        }
        let mut new_effect_address = effect_na.address.clone();
        new_effect_address.remove(action_addr);
        Some(OptionValueEffect::DenyAction(
            DeniableAction::NetworkActivity(
                NetworkActivity {
                    address: new_effect_address,
                    ..*effect_na.to_owned()
                }
                .into(),
            ),
        ))
    }

    fn options(&self, effect: &OptionValueEffect) -> Vec<OptionWithValue<&'static str>> {
        match effect {
            OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(na)) => {
                let NetworkActivity { address, .. } = na.as_ref();
                vec![
                    OptionWithValue {
                        name: "IPAddressDeny",
                        value: OptionValue::String("any".into()),
                    },
                    OptionWithValue {
                        name: "IPAddressAllow",
                        value: OptionValue::List(Box::new(ListOptionValue {
                            values: address
                                .excluded_elements()
                                .into_iter()
                                .map(|e| e.to_string())
                                .collect(),
                            value_if_empty: None,
                            option_prefix: "",
                            elem_prefix: "",
                            elem_suffix: "",
                            repeat_option: false,
                            mode: ListMode::WhiteList,
                            paths: None,
                        })),
                    },
                ]
            }
            _ => unreachable!(),
        }
    }

    fn dynamic_option_names(&self) -> &[&str] {
        &["IPAddressDeny", "IPAddressAllow"]
    }
}

// https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#CapabilityBoundingSet=
struct CapabilityBoundingSet;

impl OptionSpec for CapabilityBoundingSet {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces() && !ctx.container_unit()
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        // Note: we don't want to duplicate the kernel permission checking logic here, which would be
        // a maintenance nightmare, so in most case we over (never under!) simplify the capability's effect
        // or we don't implement it at all if too complex because the risk of breakage is too high
        let cap_effects = [
            // CAP_AUDIT_CONTROL, CAP_AUDIT_READ, CAP_AUDIT_WRITE: requires netlink socket message handling
            (
                "CAP_BLOCK_SUSPEND",
                OptionValueEffect::Multiple(vec![
                    // capabilities(7) mentions /proc/sys/wake_lock, but the kernel interface is the
                    // wake_{lock,unlock} files of the /sys/power directory:
                    // https://github.com/torvalds/linux/blob/v6.12/Documentation/ABI/testing/sysfs-power#L216
                    // https://github.com/torvalds/linux/blob/v6.12/Documentation/ABI/testing/sysfs-power#L243
                    OptionValueEffect::DenyAction(DeniableAction::Write(PathDescription::fixed(
                        "/sys/power/wake_lock",
                    ))),
                    OptionValueEffect::DenyAction(DeniableAction::Write(PathDescription::fixed(
                        "/sys/power/wake_unlock",
                    ))),
                    OptionValueEffect::DenyAction(DeniableAction::Wakeup),
                ]),
            ),
            (
                "CAP_BPF",
                OptionValueEffect::DenySyscalls(DenySyscalls::Single("bpf")),
            ),
            // CAP_CHECKPOINT_RESTORE: too complex?
            (
                "CAP_CHOWN",
                OptionValueEffect::DenySyscalls(DenySyscalls::Class("chown")),
            ),
            // CAP_DAC_OVERRIDE: too complex?
            // CAP_DAC_READ_SEARCH: too complex?
            // CAP_FOWNER: too complex?
            // CAP_FSETID: too complex?
            (
                "CAP_IPC_LOCK",
                OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenySyscalls(DenySyscalls::Class("memlock")),
                    OptionValueEffect::DenyAction(DeniableAction::LockMemoryMapping),
                    OptionValueEffect::DenyAction(DeniableAction::HugePageMemoryMapping),
                ]),
            ),
            // CAP_IPC_OWNER: too complex?
            (
                "CAP_KILL",
                OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenyAction(DeniableAction::KillOther),
                    OptionValueEffect::DenyAction(DeniableAction::AcceptKeyboardSignal),
                    // perf events signaling another process
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("perf_event_open")),
                ]),
            ),
            // TODO CAP_LEASE
            // TODO CAP_LINUX_IMMUTABLE
            // CAP_MAC_ADMIN: too complex?
            // CAP_MAC_OVERRIDE: too complex?
            (
                "CAP_MKNOD",
                OptionValueEffect::DenyAction(DeniableAction::MknodSpecial),
            ),
            // CAP_NET_ADMIN: too complex?
            // CAP_NET_BIND_SERVICE would be too complex/unreliable to handle:
            // - for IPv4 sockets, either PROT_SOCK or net.ipv4.ip_unprivileged_port_start sysctl control the provileged port threshold
            // - for other socket families, rules are different
            // CAP_NET_BROADCAST: unused
            (
                "CAP_NET_RAW",
                OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(
                        NetworkActivity {
                            af: SetSpecifier::One(SocketFamily::Other("AF_PACKET".into())),
                            proto: SetSpecifier::All,
                            kind: SetSpecifier::All,
                            local_port: SetSpecifier::All,
                            address: SetSpecifier::All,
                        }
                        .into(),
                    )),
                    OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(
                        NetworkActivity {
                            // AF_NETLINK sockets use SOCK_RAW, but does not require CAP_NET_RAW
                            af: SetSpecifier::AllExcept(vec![SocketFamily::Other(
                                "AF_NETLINK".into(),
                            )]),
                            proto: SetSpecifier::One(SocketProtocol::Other("SOCK_RAW".into())),
                            kind: SetSpecifier::All,
                            local_port: SetSpecifier::All,
                            address: SetSpecifier::All,
                        }
                        .into(),
                    )),
                    // TODO non local bind
                ]),
            ),
            (
                "CAP_PERFMON",
                OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("perf_event_open")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("bpf")),
                ]),
            ),
            // CAP_SETFCAP: too complex?
            // TODO CAP_SETGID
            // TODO CAP_SETPCAP
            // TODO CAP_SETUID
            // CAP_SYS_ADMIN: definitely too complex
            (
                "CAP_SYS_BOOT",
                OptionValueEffect::DenySyscalls(DenySyscalls::Class("reboot")),
            ),
            (
                "CAP_SYS_CHROOT",
                OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("chroot")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("setns")),
                ]),
            ),
            (
                "CAP_SYS_MODULE",
                OptionValueEffect::DenySyscalls(DenySyscalls::Class("module")),
            ),
            (
                "CAP_SYS_NICE",
                OptionValueEffect::DenySyscalls(DenySyscalls::Class("resources")),
            ),
            (
                "CAP_SYS_PACCT",
                OptionValueEffect::DenySyscalls(DenySyscalls::Single("acct")),
            ),
            (
                "CAP_SYS_PTRACE",
                OptionValueEffect::Multiple(vec![
                    // TODO distinguish other processes
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("ptrace")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("get_robust_list")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("process_vm_readv")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("process_vm_writev")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("kcmp")),
                ]),
            ),
            // CAP_SYS_RAWIO: too complex?
            // CAP_SYS_RESOURCE: too complex?
            (
                "CAP_SYS_TIME",
                OptionValueEffect::Multiple(cap_sys_time_effects()),
            ),
            (
                "CAP_SYS_TTY_CONFIG",
                OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("vhangup")),
                    OptionValueEffect::DenyAction(DeniableAction::ControlVirtualConsole),
                    OptionValueEffect::DenyAction(DeniableAction::AcceptKeyboardSignal),
                ]),
            ),
            (
                "CAP_SYSLOG",
                OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("syslog")),
                    OptionValueEffect::DenyAction(DeniableAction::Read("/dev/kmsg".into())),
                ]),
            ),
            (
                "CAP_WAKE_ALARM",
                OptionValueEffect::DenyAction(DeniableAction::SetAlarm),
            ),
        ];
        OptionDescription {
            name: "CapabilityBoundingSet",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::List(Box::new(ListOptionValue {
                    values: cap_effects.iter().map(|(c, _e)| (*c).to_owned()).collect(),
                    value_if_empty: None,
                    option_prefix: "~",
                    elem_prefix: "",
                    elem_suffix: "",
                    repeat_option: false,
                    mode: ListMode::BlackList,
                    paths: None,
                })),
                desc: OptionEffect::Cumulative(cap_effects.into_iter().map(|(_c, e)| e).collect()),
            }],
            updater: None,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#SystemCallFilter=
struct SystemCallFilter;

impl OptionSpec for SystemCallFilter {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        !matches!(ctx.hardening_opts.mode, HardeningMode::Generic)
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        /// Some services trigger different code paths depending on external run time conditions,
        /// for examples systemctl may internally use `ppoll` or not in `sd_bus_call` (`sd-bus.c`).
        /// To reduce the risk of breakage due to these missed syscalls, we maintain in this list
        /// syscall classes, that:
        /// - are not security sensitive
        /// - have a high risk of breaking the service if denied
        /// - have a possible risk of being missed at run time due to a divergent code path
        static SYSCALL_CLASSES_MISSED_RISK: LazyLock<HashSet<&str>> = LazyLock::new(|| {
            ["io-event", "signal", "sync", "timer"]
                .into_iter()
                .collect()
        });

        let mut syscall_classes: Vec<_> = SYSCALL_CLASSES
            .keys()
            .filter(|c| match ctx.hardening_opts.mode {
                HardeningMode::Generic => unreachable!(),
                HardeningMode::Standard => !SYSCALL_CLASSES_MISSED_RISK.contains(*c),
                HardeningMode::Aggressive => true,
            })
            .copied()
            .collect();
        syscall_classes.sort_unstable();

        OptionDescription {
            name: "SystemCallFilter",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::List(Box::new(ListOptionValue {
                    values: syscall_classes
                        .iter()
                        .map(|c| format!("@{c}:EPERM"))
                        .collect(),
                    value_if_empty: None,
                    option_prefix: "~",
                    elem_prefix: "",
                    elem_suffix: "",
                    repeat_option: false,
                    mode: ListMode::BlackList,
                    paths: None,
                })),
                desc: OptionEffect::Cumulative(
                    syscall_classes
                        .into_iter()
                        .map(|class| OptionValueEffect::DenySyscalls(DenySyscalls::Class(class)))
                        .collect(),
                ),
            }],
            updater: None,
        }
    }
}

//
// Warning: options values must be ordered from less to most restrictive
//

// Options model does not aim to accurately define the option's effects, it is often an oversimplification.
// However the model should always tend to make options *more* (or equally as) restrictive than what they really are,
// as to avoid suggesting options that might break execution.

// TODO APPROXIMATION
// Some options implicitly force NoNewPrivileges=true which has some effects in itself,
// which we need to model

// Address families for `RestrictAddressFamilies` and `CapabilityBoundingSet`, generated at build time
include!(concat!(env!("OUT_DIR"), "/address_families.rs"));

/// Static registry of option specifications with their enable conditions
///
/// Each specification is a type of its own, named after the systemd option it builds
pub(crate) static OPTION_SPECS: &[&dyn OptionSpec] = &[
    &ProtectSystem,
    &ProtectHome,
    &PrivateTmp,
    &PrivateDevices,
    &PrivateMounts,
    &ProtectKernelTunables,
    &ProtectKernelModules,
    &ProtectKernelLogs,
    &ProtectControlGroups,
    &ProtectProc,
    &ProcSubset,
    &LockPersonality,
    &RestrictRealtime,
    &ProtectClock,
    &MemoryDenyWriteExecute,
    &SystemCallArchitectures,
    &ReadOnlyPaths,
    &InaccessiblePaths,
    &NoExecPaths,
    &RestrictAddressFamilies,
    &PrivateNetwork,
    &SocketBindDeny,
    &IpAddressDeny,
    &CapabilityBoundingSet,
    &SystemCallFilter,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_families_are_sorted() {
        assert!(ADDRESS_FAMILIES.is_sorted());
    }
}
