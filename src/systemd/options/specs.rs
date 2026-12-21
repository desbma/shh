//! Systemd options specs

// Last updated for systemd v257

use std::{
    collections::HashSet,
    fs, iter,
    path::{Path, PathBuf},
    sync::LazyLock,
};

use anyhow::Context as _;
use itertools::Itertools as _;

use crate::{
    cl::HardeningMode,
    summarize::{
        ActivityAddress, LocalPort, NetworkActivityKind, ProgramAction, REFUSED_SYSCALL_ERRNO,
        SchedulingPolicy, SocketFamily, SocketType, split_last_command,
    },
    systemd::{
        ListOptionValue, OptionDescription,
        options::{
            DeniableAction, DenySyscalls, EmptyPathDescription, ListMode, MountedSubtree,
            NetworkDenial, OptionContext, OptionEffect, OptionUpdater, OptionValue,
            OptionValueDescription, OptionValueEffect, OptionWithValue, PROTECT_HOME_PATHS,
            PROTECT_SYSTEM_FULL_PATH, PROTECT_SYSTEM_PATHS, PathDescription, PathMount,
            SYSCALL_CLASSES, SetSpecifier, action_path_exception, common_ancestor,
            creates_entry_holding_exception, deny_actions, option_value_text,
            path_merge::drop_descendant_paths, protect_read_only_paths,
        },
    },
};

/// Pattern of files setting parameters of a clock, or the clock offsets of a time namespace
const CLOCK_CONTROL_FILE_PATTERN: &str = concat!(
    "(?-u)^(?:/proc/[0-9]+/timens_offsets",
    "|/sys/devices/(?:.+/)?ptp/ptp[0-9]+/pps_enable",
    "|/sys/kernel/time/aux_clocks/[0-9]+/aux_clock_enable)$",
);

/// Syscalls systemd 255 and later need to apply a syscall filter without setting `no_new_privs`
const CAPABILITY_SYSCALLS: [&str; 3] = ["capget", "capset", "prctl"];

/// Address families of bind rules, with their names
const BIND_RULE_FAMILIES: [(SocketFamily, &str); 2] =
    [(SocketFamily::Ipv4, "ipv4"), (SocketFamily::Ipv6, "ipv6")];

/// Socket types of bind rules, with the names of their transport protocols
const BIND_RULE_PROTOCOLS: [(SocketType, &str); 2] =
    [(SocketType::Stream, "tcp"), (SocketType::Datagram, "udp")];

//
// Warning: options values must be ordered from less to most restrictive
//

// Options model does not aim to accurately define the option's effects, it is often an oversimplification.
// However the model should always tend to make options *more* (or equally as) restrictive than what they really are,
// as to avoid suggesting options that might break execution.

// Address families for `RestrictAddressFamilies` and `CapabilityBoundingSet`, generated at build time
include!(concat!(env!("OUT_DIR"), "/address_families.rs"));

/// Static registry of option specifications with their enable conditions
///
/// Each specification is a type of its own, named after the systemd option it builds. Options resolve in this order,
/// the host paths one requires constraining those after it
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

/// Systemd option specification
pub(crate) trait OptionSpec: Sync {
    /// Builds the option description for this option
    fn build(&'static self, ctx: &OptionContext<'_>) -> OptionDescription;

    /// Returns true if this option should be enabled for the given context
    fn enabled_if(&self, _ctx: &OptionContext<'_>) -> bool {
        // Default to always enabled
        true
    }

    /// Returns true if systemd enforces this option on the control group of the service
    fn enforced_on_cgroup(&self) -> bool {
        false
    }

    /// Returns true if a user manager applies this option in a user namespace mapping only the user's UID
    fn implies_user_namespace(&self) -> bool {
        false
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectSystem=
struct ProtectSystem;

impl OptionSpec for ProtectSystem {
    fn implies_user_namespace(&self) -> bool {
        true
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let yes_paths = PROTECT_SYSTEM_PATHS.map(|p| ctx.mount_path(p));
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
            ctx.mount_path(PROTECT_SYSTEM_FULL_PATH),
        )));
        // Unlike those of the other paths, the entries of /usr and /etc fail the unit when their path is missing
        let yes_required_paths = ctx.mount_path_walk("/usr");
        let mut full_required_paths = yes_required_paths.clone();
        full_required_paths.extend(ctx.mount_path_walk(PROTECT_SYSTEM_FULL_PATH));
        OptionDescription {
            name: "ProtectSystem",
            possible_values: vec![
                OptionValueDescription {
                    value: OptionValue::Boolean(true),
                    desc: OptionEffect::Simple {
                        effect: OptionValueEffect::Multiple(protect_system_yes_nowrite),
                        required_paths: yes_required_paths,
                    },
                },
                OptionValueDescription {
                    value: OptionValue::String("full".to_owned()),
                    desc: OptionEffect::Simple {
                        effect: OptionValueEffect::Multiple(protect_system_full_nowrite),
                        required_paths: full_required_paths,
                    },
                },
                OptionValueDescription {
                    value: OptionValue::String("strict".to_owned()),
                    desc: OptionEffect::simple(OptionValueEffect::Multiple(vec![
                        // Kernel API file systems and home directories stay writable, each on its own mount
                        OptionValueEffect::ReadOnlyMount(MountedSubtree {
                            base: "/".into(),
                            exceptions: ["/dev/", "/proc/", "/sys/"]
                                .into_iter()
                                .chain(PROTECT_HOME_PATHS)
                                .map(|p| ctx.mount_path(p))
                                .collect(),
                            unmounted_exceptions: vec![],
                        }),
                        OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                    ])),
                },
            ],
            updater: None,
            reaches_unsandboxed_commands: false,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectHome=
struct ProtectHome;

impl OptionSpec for ProtectHome {
    fn implies_user_namespace(&self) -> bool {
        true
    }

    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let home_paths = PROTECT_HOME_PATHS.map(|p| ctx.mount_path(p));
        OptionDescription {
            name: "ProtectHome",
            possible_values: vec![
                OptionValueDescription {
                    value: OptionValue::String("read-only".to_owned()),
                    desc: OptionEffect::simple(OptionValueEffect::Multiple(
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
                    desc: OptionEffect::simple(OptionValueEffect::Multiple(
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
                    desc: OptionEffect::simple(OptionValueEffect::Multiple(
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
            reaches_unsandboxed_commands: false,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#PrivateTmp=
struct PrivateTmp;

impl OptionSpec for PrivateTmp {
    fn implies_user_namespace(&self) -> bool {
        true
    }

    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let tmp_paths = ["/tmp", "/var/tmp"].map(|p| ctx.mount_path(p));
        let effect = |shared| {
            OptionEffect::simple(OptionValueEffect::Multiple(
                tmp_paths
                    .iter()
                    .map(|p| {
                        OptionValueEffect::EmptyMount(EmptyPathDescription {
                            shared,
                            ..EmptyPathDescription::base(p)
                        })
                    })
                    .chain(iter::once(OptionValueEffect::DenyAction(
                        DeniableAction::HostMountNamespace,
                    )))
                    .collect(),
            ))
        };
        // `true` binds one host directory for every command of the service run with sandboxing, the others keeping
        // the host's
        let mut possible_values = vec![OptionValueDescription {
            value: OptionValue::Boolean(true),
            desc: effect(!ctx.unsandboxed_commands),
        }];
        if ctx.systemd_min_version(257, 0) {
            // `disconnected` mounts a tmpfs for each sandboxed command
            possible_values.push(OptionValueDescription {
                value: OptionValue::String("disconnected".into()),
                desc: effect(false),
            });
        }
        OptionDescription {
            name: "PrivateTmp",
            possible_values,
            updater: None,
            reaches_unsandboxed_commands: true,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#PrivateDevices=
struct PrivateDevices;

impl OptionSpec for PrivateDevices {
    fn implies_user_namespace(&self) -> bool {
        true
    }

    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let host_mounts =
            ["pts/", "shm/", "mqueue/", "hugepages/"].map(|p| PathBuf::from("/dev/").join(p));
        let device_nodes = ["null", "zero", "full", "random", "urandom", "tty", "ptmx"]
            .map(|p| PathBuf::from("/dev/").join(p));
        let mut exceptions = host_mounts.to_vec();
        let mut unmounted_exceptions = vec![PathBuf::from("/dev/log")];
        // The user manager, which cannot create device nodes, mounts the host's ones
        if ctx.is_system_instance() {
            unmounted_exceptions.extend(device_nodes);
        } else {
            exceptions.extend(device_nodes);
        }
        let effect = OptionValueEffect::Multiple(vec![
            // https://github.com/systemd/systemd/blob/v254/src/core/namespace.c#L912
            OptionValueEffect::HiddenMount(MountedSubtree {
                base: "/dev/".into(),
                exceptions,
                unmounted_exceptions,
            }),
            // The new /dev is read only, unlike the host mounts kept below it
            OptionValueEffect::ReadOnlyMount(MountedSubtree {
                base: "/dev/".into(),
                exceptions: host_mounts.into(),
                unmounted_exceptions: vec![],
            }),
            OptionValueEffect::DenySyscalls(DenySyscalls::Class("raw-io")),
            OptionValueEffect::DenyAction(DeniableAction::MknodSpecial),
            OptionValueEffect::NoExecMount(MountedSubtree::base("/dev")),
            OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
            // https://github.com/systemd/systemd/blob/v257/src/core/unit.c#L4282
            drop_capability(capctl::Cap::MKNOD),
            drop_capability(capctl::Cap::SYS_RAWIO),
        ]);
        OptionDescription::boolean("PrivateDevices", seccomp_effect(ctx, effect))
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#PrivateMounts=
struct PrivateMounts;

impl OptionSpec for PrivateMounts {
    fn implies_user_namespace(&self) -> bool {
        true
    }

    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription::boolean(
            "PrivateMounts",
            OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
        )
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectKernelTunables=
struct ProtectKernelTunables;

impl OptionSpec for ProtectKernelTunables {
    fn implies_user_namespace(&self) -> bool {
        true
    }

    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let proc_subtree = |p| MountedSubtree::base(Path::new("/proc").join(p));
        let effect = OptionValueEffect::Multiple(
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
            .into_iter()
            .map(|p| OptionValueEffect::ReadOnlyMount(proc_subtree(p)))
            .chain(
                ["kallsyms", "kcore"]
                    .into_iter()
                    .map(|p| OptionValueEffect::HiddenMount(proc_subtree(p))),
            )
            .chain([
                // https://github.com/systemd/systemd/blob/v254/src/core/namespace.c#L130
                OptionValueEffect::ReadOnlyMount(MountedSubtree::base("/sys")),
                OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
            ])
            .collect(),
        );
        OptionDescription::boolean("ProtectKernelTunables", seccomp_effect(ctx, effect))
            .sparing_unsandboxed_commands()
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectKernelModules=
struct ProtectKernelModules;

impl OptionSpec for ProtectKernelModules {
    fn implies_user_namespace(&self) -> bool {
        true
    }

    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let effect = OptionValueEffect::Multiple(vec![
            // https://github.com/systemd/systemd/blob/v254/src/core/namespace.c#L140
            OptionValueEffect::HiddenMount(MountedSubtree::base(ctx.mount_path("/lib/modules/"))),
            OptionValueEffect::HiddenMount(MountedSubtree::base(
                ctx.mount_path("/usr/lib/modules/"),
            )),
            OptionValueEffect::DenySyscalls(DenySyscalls::Class("module")),
            OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
            // https://github.com/systemd/systemd/blob/v257/src/core/unit.c#L4285
            drop_capability(capctl::Cap::SYS_MODULE),
        ]);
        OptionDescription::boolean("ProtectKernelModules", seccomp_effect(ctx, effect))
            .sparing_unsandboxed_commands()
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectKernelLogs=
struct ProtectKernelLogs;

impl OptionSpec for ProtectKernelLogs {
    fn implies_user_namespace(&self) -> bool {
        true
    }

    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let effect = OptionValueEffect::Multiple(vec![
            // https://github.com/systemd/systemd/blob/v254/src/core/namespace.c#L148
            OptionValueEffect::HiddenMount(MountedSubtree::base("/proc/kmsg")),
            OptionValueEffect::HiddenMount(MountedSubtree::base("/dev/kmsg")),
            OptionValueEffect::DenySyscalls(DenySyscalls::Single("syslog")),
            // TODO figure out about this one, systemd doc says it doesn't but tests seem to say otherwise?
            OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
            // https://github.com/systemd/systemd/blob/v257/src/core/unit.c#L4288
            drop_capability(capctl::Cap::SYSLOG),
        ]);
        OptionDescription::boolean("ProtectKernelLogs", seccomp_effect(ctx, effect))
            .sparing_unsandboxed_commands()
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
        OptionDescription::boolean(
            "ProtectControlGroups",
            OptionValueEffect::Multiple(vec![
                OptionValueEffect::ReadOnlyMount(MountedSubtree::base("/sys/fs/cgroup/")),
                OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
            ]),
        )
        .sparing_unsandboxed_commands()
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectProc=
// https://github.com/systemd/systemd/blob/v247/NEWS#L342
// https://github.com/systemd/systemd/commit/4e39995371738b04d98d27b0d34ea8fe09ec9fab
// https://docs.kernel.org/filesystems/proc.html#mount-options
struct ProtectProc;

impl OptionSpec for ProtectProc {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.is_system_instance() && ctx.kernel_min_version(5, 8, 0)
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        // Since we have no easy & reliable (race free) way to know which process belongs to
        // which user, only support the most restrictive option
        OptionDescription::single(
            "ProtectProc",
            OptionValue::String("ptraceable".to_owned()),
            OptionValueEffect::Multiple(vec![
                // The procfs mount hides these entries, mounting nothing over them
                OptionValueEffect::DenyAction(DeniableAction::PathAnyAccess(
                    PathDescription::pattern("^/proc/[0-9]+(/|$)"),
                )),
                OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
            ]),
        )
        .sparing_unsandboxed_commands()
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProcSubset=
struct ProcSubset;

impl OptionSpec for ProcSubset {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.is_system_instance() && ctx.kernel_min_version(5, 8, 0)
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription::single(
            "ProcSubset",
            OptionValue::String("pid".to_owned()),
            OptionValueEffect::Multiple(vec![
                // The procfs mount hides these entries, mounting nothing over them
                OptionValueEffect::DenyAction(DeniableAction::PathAnyAccess(
                    PathDescription::pattern("^/proc/[^/]*[^0-9/]+[^/]*"),
                )),
                OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
            ]),
        )
        .sparing_unsandboxed_commands()
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#LockPersonality=
struct LockPersonality;

impl OptionSpec for LockPersonality {
    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription::boolean(
            "LockPersonality",
            seccomp_effect(
                ctx,
                // In practice, the option allows the call if the default personality is set, but we don't
                // need to model that level of precision.
                // The "deny" model prevents false positives
                OptionValueEffect::DenySyscalls(DenySyscalls::Single("personality")),
            ),
        )
        .sparing_unsandboxed_commands()
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#RestrictRealtime=
struct RestrictRealtime;

impl OptionSpec for RestrictRealtime {
    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let effect = OptionValueEffect::Multiple(vec![
            OptionValueEffect::DenyAction(DeniableAction::SetScheduler {
                allowed_without_reset_on_fork: vec![
                    SchedulingPolicy::Normal,
                    SchedulingPolicy::Batch,
                    SchedulingPolicy::Idle,
                ],
            }),
            // Refused whatever its arguments since systemd v260.6, v261.4 and v262.1
            OptionValueEffect::DenySyscalls(DenySyscalls::Single("sched_setattr")),
        ]);
        OptionDescription::boolean("RestrictRealtime", seccomp_effect(ctx, effect))
            .sparing_unsandboxed_commands()
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectClock=
struct ProtectClock;

impl OptionSpec for ProtectClock {
    fn implies_user_namespace(&self) -> bool {
        true
    }

    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces()
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let mut effects = cap_sys_time_effects();
        // See handling of CAP_WAKE_ALARM
        effects.push(OptionValueEffect::DenyAction(DeniableAction::SetAlarm));
        // https://github.com/systemd/systemd/blob/v257/src/core/unit.c#L4291
        effects.extend([capctl::Cap::SYS_TIME, capctl::Cap::WAKE_ALARM].map(drop_capability));
        OptionDescription::boolean(
            "ProtectClock",
            seccomp_effect(ctx, OptionValueEffect::Multiple(effects)),
        )
        .sparing_unsandboxed_commands()
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#MemoryDenyWriteExecute=
// https://github.com/systemd/systemd/blob/v254/src/shared/seccomp-util.c#L1721
struct MemoryDenyWriteExecute;

impl OptionSpec for MemoryDenyWriteExecute {
    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        let effect = OptionValueEffect::Multiple(vec![
            OptionValueEffect::DenyAction(DeniableAction::MakeMemoryExecutable),
            OptionValueEffect::DenyAction(DeniableAction::WriteExecuteMemoryMapping),
        ]);
        OptionDescription::boolean("MemoryDenyWriteExecute", seccomp_effect(ctx, effect))
            .sparing_unsandboxed_commands()
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#SystemCallArchitectures=
struct SystemCallArchitectures;

impl OptionSpec for SystemCallArchitectures {
    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription::single(
            "SystemCallArchitectures",
            OptionValue::String("native".to_owned()),
            seccomp_effect(
                ctx,
                OptionValueEffect::DenyAction(DeniableAction::CompatSyscall),
            ),
        )
        .sparing_unsandboxed_commands()
    }
}

// https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#ReadWritePaths=
#[derive(Debug)]
struct ReadOnlyPaths;

impl OptionSpec for ReadOnlyPaths {
    fn implies_user_namespace(&self) -> bool {
        true
    }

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
                desc: OptionEffect::simple(OptionValueEffect::Multiple(vec![
                    OptionValueEffect::ReadOnlyMount(MountedSubtree::base("/")),
                    OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                ])),
            }],
            updater: Some(self),
            reaches_unsandboxed_commands: true,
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
            ProgramAction::Write(action_path)
            | ProgramAction::SetAttributes(action_path)
            | ProgramAction::PivotRoot(action_path) => {
                action_path_exception(action_path.to_owned())
            }
            ProgramAction::Create(action_path)
            | ProgramAction::Remove(action_path)
            | ProgramAction::RequireNoMountWithin(action_path) => action_path.parent()?.to_owned(),
            ProgramAction::RemoveAbsentFrom(dir) => dir.to_owned(),
            ProgramAction::RequireSameMount(path1, path2) => common_ancestor(path1, path2)?,
            _ => return None,
        };
        // Refuse a path with characters unsupported in option values
        option_value_text(&action_path)?;
        match cur_effect {
            OptionValueEffect::ReadOnlyMount(paths) if action_path != Path::new("/") => Some(
                OptionValueEffect::ReadOnlyMount(paths.with_exception(action_path)),
            ),
            _ => None,
        }
    }

    fn options(&self, effect: &OptionValueEffect) -> Vec<OptionWithValue<&'static str>> {
        match effect {
            OptionValueEffect::ReadOnlyMount(MountedSubtree {
                base, exceptions, ..
            }) => {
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
                        #[expect(clippy::unwrap_used)] // the updater only adds unicode exceptions
                        value: OptionValue::path_list(
                            drop_descendant_paths(exceptions)
                                .iter()
                                .map(|p| p.to_str().unwrap().to_owned())
                                .collect(),
                            ListMode::WhiteList,
                            PathMount::Writable,
                        ),
                    },
                ]
            }
            OptionValueEffect::DenyAction(denied) => path_option_denial_options(denied),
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

impl InaccessiblePaths {
    /// Convert a hidden mount into a read-only empty mount, or copy an empty mount
    fn to_empty_mount(effect: &OptionValueEffect) -> Option<EmptyPathDescription> {
        match effect {
            OptionValueEffect::HiddenMount(MountedSubtree {
                base, exceptions, ..
            }) => {
                // This will be reached only when first transforming an initial InaccessiblePaths option (HiddenMount) into
                // less restrictive EmptyMount + exceptions
                assert!(exceptions.is_empty());
                // systemd 257 and 262 fail to start a unit whose TemporaryFileSystem path holds ':' or '\'
                if base.to_string_lossy().contains([':', '\\']) {
                    return None;
                }
                Some(EmptyPathDescription::base_ro(base))
            }
            OptionValueEffect::EmptyMount(empty_paths) => Some(empty_paths.to_owned()),
            _ => None,
        }
    }
}

impl OptionSpec for InaccessiblePaths {
    fn implies_user_namespace(&self) -> bool {
        true
    }

    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.can_use_namespaces() && ctx.hardening_opts.filesystem_whitelisting
    }

    fn build(&'static self, ctx: &OptionContext<'_>) -> OptionDescription {
        // One entry for each entry of /, so that the equivalent of 'ls /' leaves the others hidden
        let possible_values = match root_entries(ctx.root) {
            Ok(base_paths) => {
                let effects = base_paths
                    .iter()
                    .map(|p| {
                        OptionValueEffect::Multiple(vec![
                            OptionValueEffect::HiddenMount(MountedSubtree::base(p)),
                            OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                        ])
                    })
                    .collect();
                vec![OptionValueDescription {
                    value: OptionValue::path_list(
                        base_paths,
                        ListMode::BlackList,
                        PathMount::Other,
                    ),
                    desc: OptionEffect::Cumulative(effects),
                }]
            }
            Err(err) => {
                log::warn!(
                    "Unable to list the entries of {root:?}, disabling InaccessiblePaths: {err:#}",
                    root = ctx.root
                );
                Vec::new()
            }
        };
        OptionDescription {
            name: "InaccessiblePaths",
            possible_values,
            // A user manager fails to start a command run without sandboxing in a unit with a
            // `TemporaryFileSystem=`
            updater: (ctx.is_system_instance() || !ctx.unsandboxed_commands).then_some(self),
            reaches_unsandboxed_commands: true,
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
            ProgramAction::Write(action_path)
            | ProgramAction::SetAttributes(action_path)
            | ProgramAction::PivotRoot(action_path) => (action_path.to_owned(), false),
            ProgramAction::Create(action_path)
            | ProgramAction::Remove(action_path)
            | ProgramAction::RequireNoMountWithin(action_path)
            | ProgramAction::BindUnixSocket(action_path) => {
                (action_path.parent().map(Path::to_path_buf)?, false)
            }
            ProgramAction::RemoveAbsentFrom(dir) => (dir.to_owned(), false),
            ProgramAction::RequireSameMount(path1, path2) => {
                (common_ancestor(path1, path2)?, false)
            }
            _ => return None,
        };
        let mut empty_paths = Self::to_empty_mount(cur_effect)?;
        let new_exception_path = action_path_exception(action_path);
        // Refuse a path with characters unsupported in option values
        option_value_text(&new_exception_path)?;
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
        if let ProgramAction::Create(created) = action
            && matches!(cur_effect, OptionValueEffect::EmptyMount(_))
            && new_exception_path == empty_paths.base
            // A writable base cannot supply the host entry that an exception at or below the created entry mounts
            && !creates_entry_holding_exception(empty_paths.exceptions(), created, prev_actions)
        {
            empty_paths.base_ro = false;
        } else if empty_paths.base.starts_with(&new_exception_path) {
            return None;
        } else if action_ro {
            empty_paths.exceptions_ro.push(new_exception_path);
        } else {
            // Exceptions below the new one are redundant
            empty_paths
                .exceptions_rw
                .retain(|e| !e.starts_with(&new_exception_path));
            empty_paths.exceptions_rw.push(new_exception_path);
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

    fn kept_path_effect(
        &self,
        cur_effect: &OptionValueEffect,
        path: &Path,
    ) -> Option<OptionValueEffect> {
        // Refuse a path with characters unsupported in option values
        option_value_text(path)?;
        let mut empty_paths = Self::to_empty_mount(cur_effect)?;
        if path != empty_paths.base {
            empty_paths.exceptions_ro.push(path.to_owned());
        }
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
                    #[expect(clippy::unwrap_used)] // the updater only adds unicode exceptions
                    let values: Vec<_> = drop_descendant_paths(paths)
                        .into_iter()
                        .map(|p| p.to_str().unwrap().to_owned())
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
            OptionValueEffect::DenyAction(denied) => path_option_denial_options(denied),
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
    fn implies_user_namespace(&self) -> bool {
        true
    }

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
                desc: OptionEffect::simple(OptionValueEffect::Multiple(vec![
                    OptionValueEffect::NoExecMount(MountedSubtree::base("/")),
                    OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                ])),
            }],
            updater: Some(self),
            // systemd spares the commands run without sandboxing, but an exception entry one of them creates is
            // missing from the mounts of the commands started before
            reaches_unsandboxed_commands: true,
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
            ProgramAction::Exec(action_path) | ProgramAction::PivotRoot(action_path) => {
                action_path.to_owned()
            }
            ProgramAction::Create(action_path)
            | ProgramAction::RequireNoMountWithin(action_path) => action_path.parent()?.to_owned(),
            ProgramAction::RequireSameMount(path1, path2) => common_ancestor(path1, path2)?,
            _ => return None,
        };
        // Refuse a path with characters unsupported in option values
        option_value_text(&action_path)?;
        match cur_effect {
            OptionValueEffect::NoExecMount(paths)
                if iter::once("/")
                    .chain(protect_read_only_paths())
                    .all(|p| action_path != Path::new(p)) =>
            {
                Some(OptionValueEffect::NoExecMount(
                    paths.with_exception(action_path),
                ))
            }
            _ => None,
        }
    }

    fn options(&self, effect: &OptionValueEffect) -> Vec<OptionWithValue<&'static str>> {
        match effect {
            OptionValueEffect::NoExecMount(MountedSubtree {
                base, exceptions, ..
            }) => {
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
                        #[expect(clippy::unwrap_used)] // the updater only adds unicode exceptions
                        value: OptionValue::path_list(
                            drop_descendant_paths(exceptions)
                                .iter()
                                .map(|p| p.to_str().unwrap().to_owned())
                                .collect(),
                            ListMode::WhiteList,
                            PathMount::Other,
                        ),
                    },
                ]
            }
            OptionValueEffect::DenyAction(denied) => path_option_denial_options(denied),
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
    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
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
                            let effect =
                                OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(
                                    NetworkDenial {
                                        af: SetSpecifier::One(af),
                                        socket_type: SetSpecifier::All,
                                        kind: SetSpecifier::All,
                                        local_port: SetSpecifier::All,
                                        address: SetSpecifier::All,
                                    }
                                    .into(),
                                ));
                            seccomp_effect(ctx, effect)
                        })
                        .collect(),
                ),
            }],
            updater: None,
            reaches_unsandboxed_commands: false,
        }
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.exec.html#PrivateNetwork=
struct PrivateNetwork;

impl OptionSpec for PrivateNetwork {
    fn implies_user_namespace(&self) -> bool {
        true
    }

    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        // May break a service using a socket file descriptor passed from another process: rare, but possible,
        // so only in aggressive mode
        ctx.can_use_namespaces() && matches!(ctx.hardening_opts.mode, HardeningMode::Aggressive)
    }

    fn build(&self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription::boolean(
            "PrivateNetwork",
            OptionValueEffect::Multiple(vec![
                OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(
                    NetworkDenial {
                        af: SetSpecifier::All,
                        socket_type: SetSpecifier::All,
                        kind: SetSpecifier::All,
                        local_port: SetSpecifier::All,
                        address: SetSpecifier::All,
                    }
                    .into(),
                )),
                // Implies a mount namespace unless PrivateMounts=false
                // https://github.com/systemd/systemd/blob/v257/src/core/execute.c#L306
                OptionValueEffect::DenyAction(DeniableAction::HostMountNamespace),
                // Entries of the network namespace in procfs and sysfs show the new namespace, lacking the host's
                // interfaces and the sysctls of the initial namespace
                OptionValueEffect::DenyAction(DeniableAction::AccessNetworkNamespaceEntry),
            ]),
        )
    }
}

// https://www.freedesktop.org/software/systemd/man/systemd.resource-control.html#SocketBindAllow=bind-rule
#[derive(Debug)]
struct SocketBindDeny;

impl OptionSpec for SocketBindDeny {
    fn enforced_on_cgroup(&self) -> bool {
        true
    }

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
                        .map(|((af, _), (socket_type, _))| {
                            OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(
                                NetworkDenial {
                                    af: SetSpecifier::One(af),
                                    socket_type: SetSpecifier::One(socket_type),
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
            reaches_unsandboxed_commands: true,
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
        let ProgramAction::NetworkActivity(na) = action else {
            return None;
        };
        // SocketBindAllow= cannot except a port the kernel picks, which a rule without port matches
        let Some(local_port @ LocalPort::Fixed(_)) = &na.local_port else {
            return None;
        };
        let mut new_effect_na = effect_na.clone();
        new_effect_na.local_port.remove(local_port);
        Some(OptionValueEffect::DenyAction(
            DeniableAction::NetworkActivity(new_effect_na),
        ))
    }

    fn options(&self, effect: &OptionValueEffect) -> Vec<OptionWithValue<&'static str>> {
        let OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(na)) = effect else {
            unreachable!()
        };
        let NetworkDenial {
            af: SetSpecifier::One(af),
            socket_type: SetSpecifier::One(socket_type),
            local_port: SetSpecifier::AllExcept(port_exceptions),
            ..
        } = na.as_ref()
        else {
            unreachable!()
        };
        let Some((_, af)) = BIND_RULE_FAMILIES.iter().find(|(f, _)| f == af) else {
            unreachable!()
        };
        let Some((_, proto)) = BIND_RULE_PROTOCOLS.iter().find(|(t, _)| t == socket_type) else {
            unreachable!()
        };
        let mut opts = Vec::with_capacity(1 + port_exceptions.len());
        opts.push(OptionWithValue {
            name: "SocketBindDeny",
            value: OptionValue::String(format!("{af}:{proto}")),
        });
        opts.extend(port_exceptions.iter().map(|port_exception| {
            let LocalPort::Fixed(port) = port_exception else {
                unreachable!()
            };
            OptionWithValue {
                name: "SocketBindAllow",
                value: OptionValue::String(format!("{af}:{proto}:{port}")),
            }
        }));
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

    fn enforced_on_cgroup(&self) -> bool {
        true
    }

    fn build(&'static self, _ctx: &OptionContext<'_>) -> OptionDescription {
        OptionDescription {
            name: "IPAddressDeny",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::String("any".into()),
                desc: OptionEffect::simple(OptionValueEffect::DenyAction(
                    DeniableAction::NetworkActivity(
                        NetworkDenial {
                            af: SetSpecifier::Some(vec![SocketFamily::Ipv4, SocketFamily::Ipv6]),
                            socket_type: SetSpecifier::All,
                            kind: SetSpecifier::Some(NetworkActivityKind::ADDRESSED.to_vec()),
                            // Every port but one the kernel picks, which a client binds to choose its source
                            // address
                            local_port: SetSpecifier::AllExcept(vec![LocalPort::KernelPicked]),
                            address: SetSpecifier::All,
                        }
                        .into(),
                    ),
                )),
            }],
            updater: Some(self),
            reaches_unsandboxed_commands: true,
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
        let ProgramAction::NetworkActivity(na) = action else {
            return None;
        };
        let ActivityAddress::Ip(action_addr) = &na.address else {
            return None;
        };
        // Unspecified addresses (:: or 0.0.0.0) mean "all interfaces" in bind(),
        // so IPAddressDeny cannot be applied
        if action_addr.is_unspecified() {
            return None;
        }
        let mut new_effect_na = effect_na.clone();
        new_effect_na.address.remove(action_addr);
        Some(OptionValueEffect::DenyAction(
            DeniableAction::NetworkActivity(new_effect_na),
        ))
    }

    fn options(&self, effect: &OptionValueEffect) -> Vec<OptionWithValue<&'static str>> {
        let OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(na)) = effect else {
            unreachable!()
        };
        let SetSpecifier::AllExcept(addresses) = &na.address else {
            unreachable!()
        };
        vec![
            OptionWithValue {
                name: "IPAddressDeny",
                value: OptionValue::String("any".into()),
            },
            OptionWithValue {
                name: "IPAddressAllow",
                value: OptionValue::List(Box::new(ListOptionValue {
                    values: addresses.iter().map(ToString::to_string).collect(),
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

    fn dynamic_option_names(&self) -> &[&str] {
        &["IPAddressDeny", "IPAddressAllow"]
    }
}

// https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#CapabilityBoundingSet=
struct CapabilityBoundingSet;

impl OptionSpec for CapabilityBoundingSet {
    fn enabled_if(&self, ctx: &OptionContext<'_>) -> bool {
        ctx.is_system_instance()
    }

    fn build(&self, ctx: &OptionContext<'_>) -> OptionDescription {
        // Note: we don't want to duplicate the kernel permission checking logic here, which would be
        // a maintenance nightmare, so in most case we over (never under!) simplify the capability's effect
        // or we don't implement it at all if too complex because the risk of breakage is too high
        let cap_effects = [
            // CAP_AUDIT_CONTROL, CAP_AUDIT_READ, CAP_AUDIT_WRITE: requires netlink socket message handling
            (
                capctl::Cap::BLOCK_SUSPEND,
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
                capctl::Cap::BPF,
                OptionValueEffect::DenySyscalls(DenySyscalls::Single("bpf")),
            ),
            // CAP_CHECKPOINT_RESTORE: too complex?
            (
                capctl::Cap::CHOWN,
                OptionValueEffect::DenySyscalls(DenySyscalls::Class("chown")),
            ),
            // CAP_DAC_OVERRIDE: too complex?
            // CAP_DAC_READ_SEARCH: too complex?
            // CAP_FOWNER: too complex?
            // CAP_FSETID: too complex?
            (
                capctl::Cap::IPC_LOCK,
                OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenySyscalls(DenySyscalls::Class("memlock")),
                    OptionValueEffect::DenyAction(DeniableAction::LockMemoryMapping),
                    OptionValueEffect::DenyAction(DeniableAction::HugePageMemoryMapping),
                ]),
            ),
            // CAP_IPC_OWNER: too complex?
            (
                capctl::Cap::KILL,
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
                capctl::Cap::MKNOD,
                OptionValueEffect::DenyAction(DeniableAction::MknodSpecial),
            ),
            // CAP_NET_ADMIN: too complex?
            // CAP_NET_BIND_SERVICE would be too complex/unreliable to handle:
            // - for IPv4 sockets, either PROT_SOCK or net.ipv4.ip_unprivileged_port_start sysctl control the provileged port threshold
            // - for other socket families, rules are different
            // CAP_NET_BROADCAST: unused
            (
                capctl::Cap::NET_RAW,
                OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(
                        NetworkDenial {
                            af: SetSpecifier::One(SocketFamily::Other("AF_PACKET".into())),
                            socket_type: SetSpecifier::All,
                            kind: SetSpecifier::All,
                            local_port: SetSpecifier::All,
                            address: SetSpecifier::All,
                        }
                        .into(),
                    )),
                    OptionValueEffect::DenyAction(DeniableAction::NetworkActivity(
                        NetworkDenial {
                            // AF_NETLINK sockets use SOCK_RAW, but does not require CAP_NET_RAW
                            af: SetSpecifier::AllExcept(vec![SocketFamily::Other(
                                "AF_NETLINK".into(),
                            )]),
                            socket_type: SetSpecifier::One(SocketType::Other("SOCK_RAW".into())),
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
                capctl::Cap::PERFMON,
                OptionValueEffect::Multiple(
                    [
                        OptionValueEffect::DenySyscalls(DenySyscalls::Single("perf_event_open")),
                        OptionValueEffect::DenySyscalls(DenySyscalls::Single("bpf")),
                    ]
                    .into_iter()
                    // Access to the memory of another process from 6.15
                    .chain(
                        ctx.kernel_min_version(6, 15, 0)
                            .then_some([
                                DeniableAction::AdviseOnOtherProcessMemory,
                                DeniableAction::InspectTracedProcess,
                                DeniableAction::InspectUntracedProcess,
                            ])
                            .into_iter()
                            .flatten()
                            .map(OptionValueEffect::DenyAction),
                    )
                    .collect(),
                ),
            ),
            // CAP_SETFCAP: too complex?
            (
                capctl::Cap::SETGID,
                OptionValueEffect::Multiple(
                    // 32-bit platforms and compat binaries use suffixed variants of these syscall names
                    [
                        "setgid",
                        "setgid32",
                        "setgid16",
                        "setregid",
                        "setregid32",
                        "setregid16",
                        "setresgid",
                        "setresgid32",
                        "setresgid16",
                        "setfsgid",
                        "setfsgid32",
                        "setfsgid16",
                        "setgroups",
                        "setgroups32",
                        "setgroups16",
                    ]
                    .into_iter()
                    .map(|sc| OptionValueEffect::DenySyscalls(DenySyscalls::Single(sc)))
                    .collect(),
                ),
            ),
            // TODO CAP_SETPCAP
            (
                capctl::Cap::SETUID,
                // Changing to an ID the process already has does not need the capability, ignoring
                // this exception only makes the model more restrictive
                // 32-bit platforms and compat binaries use suffixed variants of these syscall names
                OptionValueEffect::Multiple(
                    [
                        "setuid",
                        "setuid32",
                        "setuid16",
                        "setreuid",
                        "setreuid32",
                        "setreuid16",
                        "setresuid",
                        "setresuid32",
                        "setresuid16",
                        "setfsuid",
                        "setfsuid32",
                        "setfsuid16",
                    ]
                    .into_iter()
                    .map(|sc| OptionValueEffect::DenySyscalls(DenySyscalls::Single(sc)))
                    .collect(),
                ),
            ),
            // CAP_SYS_ADMIN: definitely too complex
            (
                capctl::Cap::SYS_BOOT,
                OptionValueEffect::DenySyscalls(DenySyscalls::Class("reboot")),
            ),
            (
                capctl::Cap::SYS_CHROOT,
                OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("chroot")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("setns")),
                ]),
            ),
            (
                capctl::Cap::SYS_MODULE,
                OptionValueEffect::DenySyscalls(DenySyscalls::Class("module")),
            ),
            (
                capctl::Cap::SYS_NICE,
                OptionValueEffect::Multiple(
                    [
                        OptionValueEffect::DenySyscalls(DenySyscalls::Class("resources")),
                        OptionValueEffect::DenyAction(DeniableAction::AdviseOnOtherProcessMemory),
                    ]
                    .into_iter()
                    // Before 6.12, advice on the caller's own memory requires the capability too
                    .chain((!ctx.kernel_min_version(6, 12, 0)).then_some(
                        OptionValueEffect::DenySyscalls(DenySyscalls::Single("process_madvise")),
                    ))
                    .collect(),
                ),
            ),
            (
                capctl::Cap::SYS_PACCT,
                OptionValueEffect::DenySyscalls(DenySyscalls::Single("acct")),
            ),
            (
                capctl::Cap::SYS_PTRACE,
                OptionValueEffect::Multiple(vec![
                    // TODO distinguish other processes
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("ptrace")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("get_robust_list")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("process_vm_readv")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("process_vm_writev")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("kcmp")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("migrate_pages")),
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("move_pages")),
                    OptionValueEffect::DenyAction(DeniableAction::InspectTracedProcess),
                    OptionValueEffect::DenyAction(DeniableAction::InspectUntracedProcess),
                    OptionValueEffect::DenyAction(DeniableAction::AdviseOnOtherProcessMemory),
                ]),
            ),
            // CAP_SYS_RAWIO: too complex?
            // CAP_SYS_RESOURCE: too complex?
            (
                capctl::Cap::SYS_TIME,
                OptionValueEffect::Multiple(cap_sys_time_effects()),
            ),
            (
                capctl::Cap::SYS_TTY_CONFIG,
                OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("vhangup")),
                    OptionValueEffect::DenyAction(DeniableAction::ControlVirtualConsole),
                    OptionValueEffect::DenyAction(DeniableAction::AcceptKeyboardSignal),
                ]),
            ),
            (
                capctl::Cap::SYSLOG,
                OptionValueEffect::Multiple(vec![
                    OptionValueEffect::DenySyscalls(DenySyscalls::Single("syslog")),
                    OptionValueEffect::DenyAction(DeniableAction::Read("/dev/kmsg".into())),
                ]),
            ),
            (
                capctl::Cap::WAKE_ALARM,
                OptionValueEffect::DenyAction(DeniableAction::SetAlarm),
            ),
        ];
        OptionDescription {
            name: "CapabilityBoundingSet",
            possible_values: vec![OptionValueDescription {
                value: OptionValue::List(Box::new(ListOptionValue {
                    values: cap_effects.iter().map(|(c, _e)| c.to_string()).collect(),
                    value_if_empty: None,
                    option_prefix: "~",
                    elem_prefix: "",
                    elem_suffix: "",
                    repeat_option: false,
                    mode: ListMode::BlackList,
                    paths: None,
                })),
                desc: OptionEffect::Cumulative(
                    cap_effects
                        .into_iter()
                        .map(|(c, e)| deny_actions(e, &[DeniableAction::RequestCapability(c)]))
                        .collect(),
                ),
            }],
            updater: None,
            reaches_unsandboxed_commands: false,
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
                        .map(|c| format!("@{c}:{REFUSED_SYSCALL_ERRNO}"))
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
                        .map(DenySyscalls::Class)
                        .map(OptionValueEffect::DenySyscalls)
                        .map(|effect| seccomp_effect(ctx, effect))
                        .collect(),
                ),
            }],
            updater: None,
            reaches_unsandboxed_commands: false,
        }
    }
}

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

/// Return the denial of requests for a capability removed from the bounding set
fn drop_capability(cap: capctl::Cap) -> OptionValueEffect {
    OptionValueEffect::DenyAction(DeniableAction::RequestCapability(cap))
}

/// Add the denial of execs granting privileges to the effect of a seccomp-based option value when the system manager
/// sets `no_new_privs` for it
fn seccomp_effect(ctx: &OptionContext<'_>, effect: OptionValueEffect) -> OptionValueEffect {
    if !ctx.is_system_instance() || ctx.privileges.root || ctx.privileges.no_new_privs {
        return effect;
    }
    let adds_no_new_privs = !ctx.systemd_min_version(255, 0)
        || effect.iter().any(|e| {
            matches!(e, OptionValueEffect::DenySyscalls(denied)
                if denied.syscalls().iter().any(|sc| CAPABILITY_SYSCALLS.contains(sc)))
        });
    if adds_no_new_privs {
        return deny_actions(effect, &[DeniableAction::ExecGrantingPrivileges]);
    }
    effect
}

/// Get the options replacing the denial of an action by a path option
fn path_option_denial_options(denied: &DeniableAction) -> Vec<OptionWithValue<&'static str>> {
    match denied {
        // Denied by the replacement options as well
        DeniableAction::ExecGrantingPrivileges
        | DeniableAction::InspectUntracedProcess
        | DeniableAction::JoinUserNamespace => Vec::new(),
        DeniableAction::HostMountNamespace => vec![OptionWithValue {
            name: "PrivateMounts",
            value: OptionValue::Boolean(true),
        }],
        _ => unreachable!(),
    }
}

/// List entries of `root` eligible for hiding as paths rooted at `/`
fn root_entries(root: &Path) -> anyhow::Result<Vec<String>> {
    // Don't make those inaccessible, systemd won't be able to start anything
    let excluded_run_dirs = [Path::new("/run"), Path::new("/proc")];
    let mut paths = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = Path::new("/").join(entry.file_name());
        // systemd follows symlinks when applying option, so exclude them
        if excluded_run_dirs.contains(&path.as_path())
            || entry
                .file_type()
                .with_context(|| format!("Failed to get the type of {:?}", entry.path()))?
                .is_symlink()
        {
            continue;
        }
        paths.push(
            option_value_text(&path)
                .with_context(|| format!("Unsupported characters in path {path:?}"))?
                .to_owned(),
        );
    }
    paths.sort_unstable();
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_families_are_sorted() {
        assert!(ADDRESS_FAMILIES.is_sorted());
    }
}
