//! Resolver code that finds options compatible with program actions

use std::{
    borrow::Cow,
    path::{Path, PathBuf},
};

use itertools::Itertools as _;

use super::{ListOptionValue, options::merge_option_paths};
use crate::{
    cl::HardeningOptions,
    summarize::ProgramAction,
    systemd::options::{
        ListMode, OptionDescription, OptionEffect, OptionUpdater, OptionValue, OptionValueEffect,
        OptionWithValue,
    },
};

/// How compatible are program actions with an option effect?
enum ActionOptionEffectCompatibility {
    Compatible,
    /// Compatible once the option is replaced by these options
    CompatibleIfChanged(Vec<OptionWithValue>),
    Incompatible,
}

/// Merge options into a list, appending those no option of the list absorbs
fn merge_options(options: &mut Vec<OptionWithValue>, others: Vec<OptionWithValue>) {
    let mut to_append = Vec::with_capacity(others.len());
    for other in others {
        if !options.iter_mut().any(|option| option.merge(&other)) {
            to_append.push(other);
        }
    }
    options.append(&mut to_append);
}

/// Update a single effect for each action failing a check against it and the actions before it, returning whether it
/// changed, or `None` if the updater offers no replacement
fn update_for_actions(
    subeff: &mut Cow<'_, OptionValueEffect>,
    updater: Option<&dyn OptionUpdater>,
    actions: &[ProgramAction],
    check: impl Fn(&OptionValueEffect, &ProgramAction, &[ProgramAction]) -> bool,
) -> Option<bool> {
    let mut changed = false;
    for (i, action) in actions.iter().enumerate() {
        let (prev_actions, _) = actions.split_at(i);
        if check(subeff, action, prev_actions) {
            continue;
        }
        let Some(new_subeff) =
            updater.and_then(|updater| updater.effect(subeff, action, prev_actions))
        else {
            log::debug!("Option effect {subeff:?} is incompatible with {action:?}");
            return None;
        };
        log::debug!(
            "Option effect {subeff:?} is incompatible with {action:?}, changing effect to {new_subeff:?}"
        );
        *subeff = Cow::Owned(new_subeff);
        changed = true;
    }
    Some(changed)
}

/// Check how compatible an effect of an option is with program actions, a working directory, and the host paths the
/// options resolved before it require
fn actions_compatible(
    eff: &OptionValueEffect,
    opt: &OptionDescription,
    all_actions: &[ProgramAction],
    sandboxed_actions: &[ProgramAction],
    working_dir: &Path,
    required_paths: &[&Path],
) -> ActionOptionEffectCompatibility {
    let updater = opt.updater;
    let mut subeffs: Vec<Cow<'_, OptionValueEffect>> = eff.iter().map(Cow::Borrowed).collect();
    for subeff in &mut subeffs {
        let reaches_all = opt.reaches_unsandboxed_commands || subeff.reaches_every_command();
        let actions = if reaches_all {
            all_actions
        } else {
            sandboxed_actions
        };
        loop {
            let Some(mut changed) = update_for_actions(
                subeff,
                updater,
                actions,
                OptionValueEffect::is_compatible_with,
            ) else {
                return ActionOptionEffectCompatibility::Incompatible;
            };
            // The exceptions of a sparing effect stay mounted for the actions of every command
            if !reaches_all {
                let Some(exceptions_changed) = update_for_actions(
                    subeff,
                    updater,
                    all_actions,
                    OptionValueEffect::keeps_exceptions_mounted,
                ) else {
                    return ActionOptionEffectCompatibility::Incompatible;
                };
                changed |= exceptions_changed;
            }
            // Checked after the actions, which can add the exceptions keeping the working directory
            if !subeff.allows_working_dir(working_dir, actions) {
                let Some(new_subeff) =
                    updater.and_then(|updater| updater.kept_path_effect(subeff, working_dir))
                else {
                    log::debug!(
                        "Option effect {subeff:?} is incompatible with working directory {working_dir:?}"
                    );
                    return ActionOptionEffectCompatibility::Incompatible;
                };
                log::debug!(
                    "Option effect {subeff:?} is incompatible with working directory {working_dir:?}, changing effect to {new_subeff:?}"
                );
                *subeff = Cow::Owned(new_subeff);
                changed = true;
            }
            for path in required_paths {
                if subeff.keeps_required_path(path) {
                    continue;
                }
                let Some(new_subeff) =
                    updater.and_then(|updater| updater.kept_path_effect(subeff, path))
                else {
                    log::debug!(
                        "Option effect {subeff:?} is incompatible with required path {path:?}"
                    );
                    return ActionOptionEffectCompatibility::Incompatible;
                };
                log::debug!(
                    "Option effect {subeff:?} is incompatible with required path {path:?}, changing effect to {new_subeff:?}"
                );
                *subeff = Cow::Owned(new_subeff);
                changed = true;
            }
            // A change can break an action checked before it
            if !changed {
                break;
            }
        }
    }

    if let Some(updater) = updater
        && subeffs.iter().any(|subeff| matches!(subeff, Cow::Owned(_)))
    {
        let mut options = Vec::new();
        for subeff in &subeffs {
            merge_options(&mut options, updater.options(subeff));
        }
        ActionOptionEffectCompatibility::CompatibleIfChanged(options)
    } else {
        ActionOptionEffectCompatibility::Compatible
    }
}

/// Filter a list option against the actions
fn resolve_list(
    opt: &OptionDescription,
    list: &ListOptionValue,
    effects: &[OptionValueEffect],
    actions: &[ProgramAction],
    sandboxed_actions: &[ProgramAction],
    working_dir: &Path,
    required_paths: &[&Path],
) -> Option<Vec<OptionWithValue>> {
    debug_assert_eq!(list.values.len(), effects.len());
    let mut changed_options = Vec::new();
    let mut enabled_list_vals = Vec::new();
    for (list_val, list_val_eff) in list.values.iter().zip(effects) {
        let compatible = actions_compatible(
            list_val_eff,
            opt,
            actions,
            sandboxed_actions,
            working_dir,
            required_paths,
        );
        let enable_opt_val = match list.mode {
            ListMode::WhiteList => {
                matches!(compatible, ActionOptionEffectCompatibility::Incompatible)
            }
            ListMode::BlackList => match compatible {
                ActionOptionEffectCompatibility::Compatible => true,
                ActionOptionEffectCompatibility::CompatibleIfChanged(new_options) => {
                    merge_options(&mut changed_options, new_options);
                    false
                }
                ActionOptionEffectCompatibility::Incompatible => false,
            },
        };
        if enable_opt_val {
            enabled_list_vals.push(list_val.to_owned());
        }
    }
    let restricts = match list.mode {
        ListMode::BlackList => !enabled_list_vals.is_empty(),
        ListMode::WhiteList => enabled_list_vals.len() < list.values.len(),
    };
    if !restricts {
        return (!changed_options.is_empty()).then_some(changed_options);
    }
    let mut options = vec![OptionWithValue {
        name: opt.name,
        value: OptionValue::List(Box::new(ListOptionValue {
            values: enabled_list_vals,
            ..list.to_owned()
        })),
    }];
    merge_options(&mut options, changed_options);
    Some(options)
}

/// Find the options compatible with the actions of all commands; those sparing unsandboxed commands are checked against
/// the actions of the sandboxed ones, and against those of every command for keeping their exceptions mounted
pub(crate) fn resolve(
    opts: &Vec<OptionDescription>,
    actions: &[ProgramAction],
    sandboxed_actions: &[ProgramAction],
    working_dir: &Path,
    hardening_opts: &HardeningOptions,
) -> Vec<OptionWithValue> {
    log::info!(
        "Enabled support for systemd options: {}",
        opts.iter().join(", ")
    );
    log::debug!("{opts:#?}");

    let mut resolved_opts = Vec::new();
    // Host paths the effects of the values resolved so far require
    let mut required_paths = Vec::new();
    for opt in opts {
        // Try candidate values from most to least restrictive
        for opt_value_desc in opt.possible_values.iter().rev() {
            match &opt_value_desc.desc {
                OptionEffect::Simple {
                    effect,
                    required_paths: value_required_paths,
                } => {
                    match actions_compatible(
                        effect,
                        opt,
                        actions,
                        sandboxed_actions,
                        working_dir,
                        &required_paths,
                    ) {
                        ActionOptionEffectCompatibility::Compatible => {
                            resolved_opts.push(OptionWithValue {
                                name: opt.name,
                                value: opt_value_desc.value.clone(),
                            });
                        }
                        ActionOptionEffectCompatibility::CompatibleIfChanged(options) => {
                            resolved_opts.extend(options);
                        }
                        ActionOptionEffectCompatibility::Incompatible => continue,
                    }
                    required_paths.extend(value_required_paths.iter().map(PathBuf::as_path));
                }
                OptionEffect::Cumulative(effects) => {
                    let OptionValue::List(list) = &opt_value_desc.value else {
                        unreachable!()
                    };
                    let Some(options) = resolve_list(
                        opt,
                        list,
                        effects,
                        actions,
                        sandboxed_actions,
                        working_dir,
                        &required_paths,
                    ) else {
                        continue;
                    };
                    resolved_opts.extend(options);
                }
            }
            resolved_opts.extend(opt.required_option.clone());
            break;
        }
    }

    merge_option_paths(
        &mut resolved_opts,
        actions,
        hardening_opts.merge_paths_threshold,
    );

    // Deduplicate
    resolved_opts.into_iter().unique().collect()
}

#[expect(clippy::shadow_unrelated)]
#[cfg(test)]
mod tests {
    use std::{
        ffi::OsStr,
        fs,
        net::IpAddr,
        num::{NonZeroU16, NonZeroUsize},
        os::unix::{self, ffi::OsStrExt as _},
        slice,
    };

    use itertools::iproduct;

    use super::*;
    use crate::{
        cl::HardeningMode,
        summarize::{
            ActivityAddress, LocalPort, NetworkActivity, NetworkActivityKind, SchedulingPolicy,
            SocketFamily, SocketType,
        },
        sysctl,
        systemd::{
            self, KernelVersion, OptionContext, ProcessPrivileges, SystemdVersion, build_options,
            first_unrecognized_option_line,
        },
    };

    /// Options a user manager applies in a user namespace
    const USER_NAMESPACE_OPTIONS: [&str; 13] = [
        "ProtectSystem",
        "ProtectHome",
        "PrivateTmp",
        "PrivateDevices",
        "PrivateMounts",
        "ProtectKernelTunables",
        "ProtectKernelModules",
        "ProtectKernelLogs",
        "ProtectClock",
        "ReadOnlyPaths",
        "InaccessiblePaths",
        "NoExecPaths",
        "PrivateNetwork",
    ];

    fn test_options_standard(names: &[&str]) -> (Vec<OptionDescription>, HardeningOptions) {
        test_options_within(
            tempfile::tempdir().unwrap().path(),
            &SystemdVersion::new(254, 0),
            names,
            HardeningOptions::standard(),
        )
    }

    fn test_options_within(
        root: &Path,
        sd_version: &SystemdVersion,
        names: &[&str],
        base_opts: HardeningOptions,
    ) -> (Vec<OptionDescription>, HardeningOptions) {
        let kernel_version = KernelVersion::new(6, 4, 0);
        let hardening_opts = HardeningOptions {
            systemd_options: Some(names.iter().map(|n| (*n).to_owned()).collect()),
            ..base_opts
        };
        let sysctl = sysctl::State::none();
        (
            build_options(&OptionContext {
                systemd_version: sd_version,
                kernel_version: &kernel_version,
                sysctl_state: &sysctl,
                instance_kind: &systemd::InstanceKind::System,
                privileges: &ProcessPrivileges::ROOT,
                root,
                hardening_opts: &hardening_opts,
                unsandboxed_commands: false,
            }),
            hardening_opts,
        )
    }

    fn test_options_strict(names: &[&str]) -> (Vec<OptionDescription>, HardeningOptions) {
        let hardening_opts = HardeningOptions {
            systemd_options: Some(names.iter().map(|n| (*n).to_owned()).collect()),
            ..HardeningOptions::strict()
        };
        (
            build_test_options(
                254,
                &systemd::InstanceKind::System,
                &ProcessPrivileges::ROOT,
                &hardening_opts,
            ),
            hardening_opts,
        )
    }

    fn build_test_options(
        systemd_major: u16,
        instance_kind: &systemd::InstanceKind,
        privileges: &ProcessPrivileges,
        hardening_opts: &HardeningOptions,
    ) -> Vec<OptionDescription> {
        // Top-level entries of a usual root, so that options listing it do not depend on the host's
        let root = tempfile::tempdir().unwrap();
        for dir in ["dev", "etc", "opt", "proc", "run", "tmp", "usr", "var"] {
            fs::create_dir(root.path().join(dir)).unwrap();
        }
        unix::fs::symlink("usr", root.path().join("bin")).unwrap();
        build_options(&OptionContext {
            systemd_version: &SystemdVersion::new(systemd_major, 0),
            kernel_version: &KernelVersion::new(6, 4, 0),
            sysctl_state: &sysctl::State::all(),
            instance_kind,
            privileges,
            root: root.path(),
            hardening_opts,
            unsandboxed_commands: false,
        })
    }

    /// Build options for a unit with unsandboxed commands, within a root with the usual entries
    fn test_options_unsandboxed(
        sd_version: &SystemdVersion,
        instance_kind: &systemd::InstanceKind,
        names: &[&str],
        base_opts: HardeningOptions,
    ) -> (Vec<OptionDescription>, HardeningOptions) {
        let root = tempfile::tempdir().unwrap();
        for dir in ["etc", "tmp", "usr", "var"] {
            fs::create_dir(root.path().join(dir)).unwrap();
        }
        let hardening_opts = HardeningOptions {
            systemd_options: Some(names.iter().map(|n| (*n).to_owned()).collect()),
            ..base_opts
        };
        (
            build_options(&OptionContext {
                systemd_version: sd_version,
                kernel_version: &KernelVersion::new(6, 4, 0),
                sysctl_state: &sysctl::State::all(),
                instance_kind,
                privileges: &ProcessPrivileges::ROOT,
                root: root.path(),
                hardening_opts: &hardening_opts,
                unsandboxed_commands: true,
            }),
            hardening_opts,
        )
    }

    /// Assert that the described options can generate each resolved one
    fn assert_generated(resolved: &[OptionWithValue], opts: &[OptionDescription]) {
        let text = resolved.iter().join("\n");
        assert_eq!(first_unrecognized_option_line(&text, opts), None);
    }

    /// Resolve options for the actions of sandboxed commands
    fn resolve(
        opts: &Vec<OptionDescription>,
        actions: &[ProgramAction],
        working_dir: &Path,
        hardening_opts: &HardeningOptions,
    ) -> Vec<OptionWithValue> {
        let resolved = super::resolve(opts, actions, actions, working_dir, hardening_opts);
        assert_generated(&resolved, opts);
        resolved
    }

    /// Resolve options, and format them
    fn resolve_strings(
        opts: &Vec<OptionDescription>,
        actions: &[ProgramAction],
        working_dir: &Path,
        hardening_opts: &HardeningOptions,
    ) -> Vec<String> {
        resolve(opts, actions, working_dir, hardening_opts)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Resolve options for the actions of all commands and those of the sandboxed ones, and format them
    fn resolve_strings_unsandboxed(
        opts: &Vec<OptionDescription>,
        actions: &[ProgramAction],
        sandboxed_actions: &[ProgramAction],
        hardening_opts: &HardeningOptions,
    ) -> Vec<String> {
        let resolved = super::resolve(
            opts,
            actions,
            sandboxed_actions,
            Path::new("/"),
            hardening_opts,
        );
        assert_generated(&resolved, opts);
        resolved.iter().map(ToString::to_string).collect()
    }

    /// Tell whether `CapabilityBoundingSet` drops a capability for program actions on a kernel version
    fn drops_cap(kernel_version: &KernelVersion, actions: &[ProgramAction], cap: &str) -> bool {
        let hardening_opts = HardeningOptions {
            systemd_options: Some(vec!["CapabilityBoundingSet".to_owned()]),
            ..HardeningOptions::standard()
        };
        let opts = build_options(&OptionContext {
            systemd_version: &SystemdVersion::new(257, 0),
            kernel_version,
            sysctl_state: &sysctl::State::none(),
            instance_kind: &systemd::InstanceKind::System,
            privileges: &ProcessPrivileges::ROOT,
            root: tempfile::tempdir().unwrap().path(),
            hardening_opts: &hardening_opts,
            unsandboxed_commands: false,
        });
        let candidates = resolve(&opts, actions, Path::new("/"), &hardening_opts);
        assert_eq!(candidates.len(), 1);
        candidates[0].to_string().contains(cap)
    }

    #[test]
    fn resolve_protect_system() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["ProtectSystem"]);

        for (actions, expected) in [
            (vec![], Some("strict")),
            (
                vec![ProgramAction::Write("/sys/whatever".into())],
                Some("strict"),
            ),
            (
                vec![ProgramAction::Write("/var/cache/whatever".into())],
                Some("full"),
            ),
            (
                vec![ProgramAction::Write("/etc/plop.conf".into())],
                Some("true"),
            ),
            (vec![ProgramAction::Write("/usr/bin/false".into())], None),
            // A special file stays writable on a read-only mount, unlike its attributes
            (
                vec![ProgramAction::WriteSpecial("/usr/lib/fifo".into())],
                Some("strict"),
            ),
            (
                vec![ProgramAction::SetAttributes("/var/lib/fifo".into())],
                Some("full"),
            ),
            (
                vec![ProgramAction::SetAttributes("/usr/bin/false".into())],
                None,
            ),
            (vec![ProgramAction::PivotRoot("/usr/lib/jail".into())], None),
        ] {
            let candidates: Vec<_> = resolve(&opts, &actions, Path::new("/"), &hardening_opts)
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(
                candidates,
                expected.map(|v| format!("ProtectSystem={v}")).as_slice()
            );
        }
    }

    #[test]
    fn resolve_protect_system_strict_implicit_writable() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["ProtectSystem"]);

        for (action, value) in [
            (ProgramAction::Write("/home/user/file".into()), "strict"),
            (ProgramAction::Create("/root/file".into()), "strict"),
            (
                ProgramAction::Remove("/run/user/1000/file".into()),
                "strict",
            ),
            // These directories are mounts apart from the root
            (
                ProgramAction::RequireSameMount("/".into(), "/home/user".into()),
                "full",
            ),
            (
                ProgramAction::RequireSameMount("/home".into(), "/home/user".into()),
                "strict",
            ),
        ] {
            let candidates = resolve(&opts, &[action], Path::new("/"), &hardening_opts);
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].to_string(), format!("ProtectSystem={value}"));
        }
    }

    #[test]
    fn resolve_protect_home() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["ProtectHome"]);

        for (actions, expected) in [
            (vec![], Some("true")),
            // Home directories stay visible, read only
            (
                vec![ProgramAction::Read("/home/user/data".into())],
                Some("read-only"),
            ),
            (
                vec![ProgramAction::Read("/home/data".into())],
                Some("read-only"),
            ),
            (
                vec![ProgramAction::Exec("/home/data".into())],
                Some("read-only"),
            ),
            (vec![ProgramAction::Write("/home/user/data".into())], None),
            (vec![ProgramAction::Write("/home/data".into())], None),
            (
                vec![ProgramAction::WriteSpecial("/home/user/fifo".into())],
                Some("read-only"),
            ),
            (
                vec![ProgramAction::SetAttributes("/home/user/data".into())],
                None,
            ),
            (
                vec![ProgramAction::Read("/run/user/1000/data".into())],
                Some("read-only"),
            ),
            (
                vec![ProgramAction::Write("/run/user/1000/data".into())],
                None,
            ),
            (
                vec![ProgramAction::PivotRoot("/home/user/jail".into())],
                None,
            ),
            // The empty tmpfs is read only, its base included
            (vec![ProgramAction::Write("/home".into())], None),
            (vec![ProgramAction::Create("/home/data".into())], None),
            (vec![ProgramAction::Create("/root/data".into())], None),
            (vec![ProgramAction::Create("/home/user/data".into())], None),
            // Home directories are mounts apart from the root
            (
                vec![
                    ProgramAction::Read("/home/data".into()),
                    ProgramAction::RequireSameMount("/home/data".into(), "/var/lib/data".into()),
                ],
                None,
            ),
        ] {
            let candidates: Vec<_> = resolve(&opts, &actions, Path::new("/"), &hardening_opts)
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(
                candidates,
                expected.map(|v| format!("ProtectHome={v}")).as_slice()
            );
        }
    }

    #[test]
    fn resolve_private_tmp() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["PrivateTmp"]);
        let expected = [OptionWithValue {
            name: "PrivateTmp",
            value: OptionValue::Boolean(true),
        }];

        assert_eq!(
            resolve(&opts, &[], Path::new("/"), &hardening_opts),
            expected
        );
        let actions = [ProgramAction::Create("/tmp/data".into())];
        assert_eq!(
            resolve(&opts, &actions, Path::new("/"), &hardening_opts),
            expected
        );
        for path in ["/tmp", "/var/tmp"] {
            let actions = [ProgramAction::Write(path.into())];
            assert_eq!(
                resolve(&opts, &actions, Path::new("/"), &hardening_opts),
                expected
            );
        }
        // The empty base lacks the content of a new root
        let actions = [ProgramAction::PivotRoot("/tmp".into())];
        assert!(resolve(&opts, &actions, Path::new("/"), &hardening_opts).is_empty());
        // An absent entry is absent from the empty mount too, and so is a host directory a rename moves it to
        let actions = [ProgramAction::RemoveAbsentFrom("/tmp".into())];
        assert_eq!(
            resolve(&opts, &actions, Path::new("/"), &hardening_opts),
            expected
        );
        let actions = [
            ProgramAction::RequireSameMount("/tmp".into(), "/tmp/dir".into()),
            ProgramAction::RemoveAbsentFrom("/tmp".into()),
        ];
        assert_eq!(
            resolve(&opts, &actions, Path::new("/"), &hardening_opts),
            expected
        );
        let actions = [ProgramAction::RemoveAbsentFrom("/tmp/dir".into())];
        assert!(resolve(&opts, &actions, Path::new("/"), &hardening_opts).is_empty());
        // A socket bound on the empty mount is out of reach of the host
        let actions = [
            ProgramAction::Create("/tmp/sock".into()),
            ProgramAction::BindUnixSocket("/tmp/sock".into()),
        ];
        assert!(resolve(&opts, &actions, Path::new("/"), &hardening_opts).is_empty());

        for action in [
            ProgramAction::Read("/tmp/data".into()),
            ProgramAction::Write("/tmp/data".into()),
            ProgramAction::WriteSpecial("/tmp/data".into()),
            ProgramAction::SetAttributes("/tmp/data".into()),
            ProgramAction::Exec("/tmp/data".into()),
            ProgramAction::Remove("/tmp/data".into()),
            ProgramAction::PivotRoot("/tmp/data".into()),
        ] {
            assert!(
                resolve(
                    &opts,
                    slice::from_ref(&action),
                    Path::new("/"),
                    &hardening_opts
                )
                .is_empty()
            );
            let actions = [action.clone(), ProgramAction::Create("/tmp/data".into())];
            assert!(resolve(&opts, &actions, Path::new("/"), &hardening_opts).is_empty());
            let actions = [ProgramAction::Create("/tmp/data".into()), action];
            assert_eq!(
                resolve(&opts, &actions, Path::new("/"), &hardening_opts),
                expected
            );
        }
    }

    #[test]
    fn resolve_private_tmp_across_commands() {
        let _ = simple_logger::SimpleLogger::new().init();

        for (sd_version, value) in [
            (SystemdVersion::new(254, 0), OptionValue::Boolean(true)),
            (
                SystemdVersion::new(257, 0),
                OptionValue::String("disconnected".into()),
            ),
        ] {
            let (opts, hardening_opts) = test_options_within(
                tempfile::tempdir().unwrap().path(),
                &sd_version,
                &["PrivateTmp"],
                HardeningOptions::standard(),
            );
            let expected = [OptionWithValue {
                name: "PrivateTmp",
                value,
            }];
            let expected_across = [OptionWithValue {
                name: "PrivateTmp",
                value: OptionValue::Boolean(true),
            }];
            for access in [
                ProgramAction::Read("/tmp/data".into()),
                ProgramAction::Write("/tmp/data".into()),
                ProgramAction::Exec("/tmp/data".into()),
                ProgramAction::Remove("/tmp/data".into()),
                ProgramAction::Create("/tmp/data/file".into()),
            ] {
                let mut actions = vec![
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/tmp/data".into()),
                    access,
                ];
                assert_eq!(
                    resolve(&opts, &actions, Path::new("/"), &hardening_opts),
                    expected
                );
                // Another entry an earlier command created does not count
                actions.insert(0, ProgramAction::Create("/tmp/other".into()));
                actions.insert(0, ProgramAction::CommandStart);
                assert_eq!(
                    resolve(&opts, &actions, Path::new("/"), &hardening_opts),
                    expected
                );
                actions.insert(actions.len() - 1, ProgramAction::CommandStart);
                assert_eq!(
                    resolve(&opts, &actions, Path::new("/"), &hardening_opts),
                    expected_across
                );
                // A creation may open the entry of the earlier command
                actions.insert(actions.len() - 1, ProgramAction::Create("/tmp/data".into()));
                assert_eq!(
                    resolve(&opts, &actions, Path::new("/"), &hardening_opts),
                    expected_across
                );
            }
        }
    }

    #[test]
    fn resolve_unsandboxed_command() {
        let (opts, hardening_opts) = test_options_unsandboxed(
            &SystemdVersion::new(257, 0),
            &systemd::InstanceKind::System,
            &[
                "ProtectSystem",
                "PrivateDevices",
                "SocketBindDeny",
                "SystemCallFilter",
            ],
            HardeningOptions::standard(),
        );
        let sandboxed = [
            ProgramAction::CommandStart,
            ProgramAction::Syscalls(["read".parse().unwrap()].into()),
        ];
        let unsandboxed = [
            ProgramAction::CommandStart,
            ProgramAction::Write("/etc/plop.conf".into()),
            ProgramAction::Syscalls(["mount".parse().unwrap()].into()),
            ProgramAction::NetworkActivity(
                NetworkActivity {
                    af: SocketFamily::Ipv4,
                    socket_type: SocketType::Stream,
                    kind: NetworkActivityKind::Bind,
                    local_port: Some(LocalPort::Fixed(NonZeroU16::new(8080).unwrap())),
                    address: ActivityAddress::Ip("127.0.0.1".parse::<IpAddr>().unwrap()),
                }
                .into(),
            ),
            ProgramAction::Read("/dev/sda".into()),
        ];
        let actions = [unsandboxed.as_slice(), &sandboxed].concat();
        let candidates = resolve_strings_unsandboxed(&opts, &actions, &sandboxed, &hardening_opts);
        // The options sparing the unsandboxed command ignore its write and its syscalls, the others count its bind
        // and its device read
        assert_eq!(candidates[0], "ProtectSystem=strict");
        assert_eq!(
            candidates[1],
            "SocketBindDeny=ipv4:udp\nSocketBindDeny=ipv6:tcp\nSocketBindDeny=ipv6:udp"
        );
        assert!(
            candidates[2].starts_with("SystemCallFilter=")
                && candidates[2].contains("@mount:EPERM")
        );
        assert_eq!(candidates.len(), 3);

        // The same actions from a sandboxed command
        let candidates = resolve_strings_unsandboxed(&opts, &actions, &actions, &hardening_opts);
        assert_eq!(candidates[0], "ProtectSystem=true");
        assert!(!candidates[2].contains("@mount:EPERM"));

        // The address family filter spares the unsandboxed command's bind, the IP address filter counts it
        let (opts, hardening_opts) = test_options_unsandboxed(
            &SystemdVersion::new(257, 0),
            &systemd::InstanceKind::System,
            &["RestrictAddressFamilies", "PrivateNetwork", "IPAddressDeny"],
            HardeningOptions::strict(),
        );
        assert_eq!(
            resolve_strings_unsandboxed(&opts, &actions, &sandboxed, &hardening_opts),
            [
                "RestrictAddressFamilies=none",
                "IPAddressDeny=any",
                "IPAddressAllow=127.0.0.1"
            ]
        );
    }

    #[test]
    fn resolve_unsandboxed_command_mount_namespace() {
        // An unsandboxed command runs in the mount namespace of the unit
        let (opts, hardening_opts) = test_options_unsandboxed(
            &SystemdVersion::new(257, 0),
            &systemd::InstanceKind::System,
            &[
                "ProtectSystem",
                "ProtectKernelModules",
                "PrivateMounts",
                "LockPersonality",
            ],
            HardeningOptions::standard(),
        );
        let actions = [
            ProgramAction::CommandStart,
            ProgramAction::HostMountNamespace,
        ];
        assert_eq!(
            resolve_strings_unsandboxed(&opts, &actions, &[], &hardening_opts),
            ["LockPersonality=true"]
        );
    }

    #[test]
    fn resolve_private_tmp_unsandboxed_commands() {
        // Temporary directories are conservatively modeled as unshared when unsandboxed commands are present
        for sd_version in [SystemdVersion::new(254, 0), SystemdVersion::new(257, 0)] {
            let (opts, hardening_opts) = test_options_unsandboxed(
                &sd_version,
                &systemd::InstanceKind::System,
                &["PrivateTmp"],
                HardeningOptions::standard(),
            );
            let create = [
                ProgramAction::CommandStart,
                ProgramAction::Create("/tmp/data".into()),
            ];
            let read = [
                ProgramAction::CommandStart,
                ProgramAction::Read("/tmp/data".into()),
            ];
            let actions = [create.as_slice(), &read].concat();
            // Created by the unsandboxed command, by the sandboxed one, then by a sandboxed one for another
            for sandboxed in [read.as_slice(), &create, &actions] {
                assert!(
                    resolve_strings_unsandboxed(&opts, &actions, sandboxed, &hardening_opts)
                        .is_empty()
                );
            }
            // A command reading back its own file
            let actions = [create.as_slice(), &read[1..]].concat();
            for sandboxed in [[].as_slice(), &actions] {
                assert_eq!(
                    resolve_strings_unsandboxed(&opts, &actions, sandboxed, &hardening_opts).len(),
                    1
                );
            }
        }
    }

    #[test]
    fn resolve_inaccessible_paths_user_unsandboxed_commands() {
        // The user manager fails to start an unsandboxed command of a unit with a `TemporaryFileSystem=`
        let actions = [
            ProgramAction::CommandStart,
            ProgramAction::Read("/etc/hostname".into()),
        ];
        for (instance_kind, expected) in [
            (
                systemd::InstanceKind::System,
                vec![
                    "InaccessiblePaths=-/tmp -/usr -/var",
                    "TemporaryFileSystem=/etc:ro",
                    "BindReadOnlyPaths=-/etc/hostname",
                    "PrivateMounts=true",
                ],
            ),
            (
                systemd::InstanceKind::User,
                vec!["InaccessiblePaths=-/tmp -/usr -/var"],
            ),
        ] {
            let (opts, hardening_opts) = test_options_unsandboxed(
                &SystemdVersion::new(257, 0),
                &instance_kind,
                &["InaccessiblePaths"],
                HardeningOptions {
                    filesystem_whitelisting: true,
                    ..HardeningOptions::standard()
                },
            );
            assert_eq!(
                resolve_strings_unsandboxed(&opts, &actions, &[], &hardening_opts),
                expected
            );
        }
    }

    #[test]
    fn resolve_no_exec_paths_unsandboxed_changes() {
        // An unsandboxed command changes an executable entry after the sandboxed command's mounts are set up
        let (opts, hardening_opts) = test_options_unsandboxed(
            &SystemdVersion::new(257, 0),
            &systemd::InstanceKind::System,
            &["NoExecPaths"],
            HardeningOptions {
                filesystem_whitelisting: true,
                ..HardeningOptions::standard()
            },
        );
        let dir = Path::new("/var/lib/service");
        let helper = dir.join("helper");
        let helper_old = dir.join("helper.old");
        let sandboxed = [
            ProgramAction::CommandStart,
            ProgramAction::Exec(helper.clone()),
        ];
        for unsandboxed in [
            vec![
                ProgramAction::Exec("/usr/bin/install".into()),
                ProgramAction::Create(helper.clone()),
            ],
            vec![
                ProgramAction::Remove(helper.clone()),
                ProgramAction::RequireSameMount(helper.clone(), dir.into()),
                ProgramAction::Create(helper.clone()),
            ],
            vec![
                ProgramAction::Read(helper.clone()),
                ProgramAction::Create(helper.clone()),
                ProgramAction::RequireSameMount(helper.clone(), dir.into()),
            ],
            vec![
                ProgramAction::Remove(helper.clone()),
                ProgramAction::Create(helper_old.clone()),
                ProgramAction::RequireNoMountWithin(helper.clone()),
                ProgramAction::RequireSameMount(helper_old.clone(), dir.into()),
                ProgramAction::Create(helper.clone()),
            ],
        ] {
            let actions = [
                sandboxed.as_slice(),
                &[ProgramAction::CommandStart],
                &unsandboxed,
            ]
            .concat();
            assert_eq!(
                resolve_strings_unsandboxed(&opts, &actions, &sandboxed, &hardening_opts),
                [
                    "NoExecPaths=-/",
                    "ExecPaths=-/var/lib/service",
                    "PrivateMounts=true"
                ]
            );
        }
        // Two directory removals fail on nonempty directories before a rename carries the executable away
        let bin = dir.join("bin");
        let current = bin.join("current");
        let sandboxed = [
            ProgramAction::CommandStart,
            ProgramAction::Exec(current.join("tool")),
        ];
        let unsandboxed = [
            ProgramAction::CommandStart,
            ProgramAction::RequireSameMount(dir.into(), "/var/lib".into()),
            ProgramAction::RequireSameMount(bin, dir.into()),
            ProgramAction::RequireNoMountWithin(current),
        ];
        let actions = [sandboxed.as_slice(), &unsandboxed].concat();
        assert_eq!(
            resolve_strings_unsandboxed(&opts, &actions, &sandboxed, &hardening_opts),
            [
                "NoExecPaths=-/",
                "ExecPaths=-/var/lib",
                "PrivateMounts=true"
            ]
        );
    }

    #[test]
    fn resolve_protect_system_unsandboxed_exception() {
        // An unsandboxed command changes an entry holding an exception, or acts on a base path
        let (opts, hardening_opts) = test_options_unsandboxed(
            &SystemdVersion::new(257, 0),
            &systemd::InstanceKind::System,
            &["ProtectSystem"],
            HardeningOptions::standard(),
        );
        for (sandboxed_action, unsandboxed, expected) in [
            (
                ProgramAction::Write("/home/user/state".into()),
                vec![ProgramAction::Create("/home".into())],
                "ProtectSystem=full",
            ),
            // A creation failing on the existing entry, like `mkdir -p` of a directory below it
            (
                ProgramAction::Write("/home/user/state".into()),
                vec![
                    ProgramAction::Read("/home".into()),
                    ProgramAction::Create("/home".into()),
                ],
                "ProtectSystem=strict",
            ),
            (
                ProgramAction::Write("/home/user/state".into()),
                vec![
                    ProgramAction::Remove("/home".into()),
                    ProgramAction::RequireSameMount("/home".into(), "/".into()),
                    ProgramAction::Create("/home".into()),
                ],
                "ProtectSystem=full",
            ),
            (
                ProgramAction::Write("/home/user/state".into()),
                vec![ProgramAction::RequireNoMountWithin("/home".into())],
                "ProtectSystem=full",
            ),
            (
                ProgramAction::Write("/home/user/state".into()),
                vec![ProgramAction::Create("/etc/state".into())],
                "ProtectSystem=strict",
            ),
            (
                ProgramAction::Write("/var/lib/state".into()),
                vec![ProgramAction::RequireSameMount(
                    "/etc/a".into(),
                    "/var/b".into(),
                )],
                "ProtectSystem=full",
            ),
            (
                ProgramAction::Write("/var/lib/state".into()),
                vec![ProgramAction::RequireNoMountWithin("/etc".into())],
                "ProtectSystem=full",
            ),
        ] {
            let sandboxed = [ProgramAction::CommandStart, sandboxed_action];
            let actions = [
                sandboxed.as_slice(),
                &[ProgramAction::CommandStart],
                &unsandboxed,
            ]
            .concat();
            assert_eq!(
                resolve_strings_unsandboxed(&opts, &actions, &sandboxed, &hardening_opts),
                [expected]
            );
        }
    }

    #[test]
    fn resolve_symlinked_mount_paths() {
        let _ = simple_logger::SimpleLogger::new().init();

        let root = tempfile::tempdir().unwrap();
        for dir in ["var/home", "usr/bin", "usr/lib"] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        for (target, link) in [
            ("var/home", "home"),
            ("/var/config", "etc"),
            ("/var/lib/tmp", "tmp"),
            ("/var/lib/vartmp", "var/tmp"),
            ("/var/lib/efi", "efi"),
            ("usr/bin", "bin"),
            ("/opt/lib", "lib"),
            ("/opt/modules", "usr/lib/modules"),
        ] {
            unix::fs::symlink(target, root.path().join(link)).unwrap();
        }
        let (opts, hardening_opts) = test_options_within(
            root.path(),
            &SystemdVersion::new(254, 0),
            &[
                "ProtectHome",
                "ProtectSystem",
                "PrivateTmp",
                "ProtectKernelModules",
            ],
            HardeningOptions::standard(),
        );

        for (name, actions, expected) in [
            (
                "ProtectHome",
                vec![ProgramAction::Read("/var/home/user/f".into())],
                Some("ProtectHome=read-only"),
            ),
            (
                "ProtectHome",
                vec![ProgramAction::Read("/home".into())],
                Some("ProtectHome=true"),
            ),
            (
                "ProtectSystem",
                vec![ProgramAction::Write("/var/home/user/f".into())],
                Some("ProtectSystem=strict"),
            ),
            (
                "ProtectSystem",
                vec![ProgramAction::RequireSameMount(
                    "/".into(),
                    "/var/home".into(),
                )],
                Some("ProtectSystem=full"),
            ),
            (
                "ProtectSystem",
                vec![ProgramAction::Write("/var/lib/efi/f".into())],
                None,
            ),
            (
                "ProtectSystem",
                vec![ProgramAction::Write("/var/config/service.conf".into())],
                Some("ProtectSystem=true"),
            ),
            // /bin resolves below /usr, and gets no separate mount
            (
                "ProtectSystem",
                vec![
                    ProgramAction::Write("/var/lib/f".into()),
                    ProgramAction::RequireSameMount("/usr".into(), "/usr/bin/true".into()),
                ],
                Some("ProtectSystem=full"),
            ),
            (
                "PrivateTmp",
                vec![ProgramAction::Read("/var/lib/tmp/f".into())],
                None,
            ),
            (
                "PrivateTmp",
                vec![ProgramAction::Read("/var/lib/vartmp/f".into())],
                None,
            ),
            (
                "PrivateTmp",
                vec![ProgramAction::Read("/var/tmp".into())],
                Some("PrivateTmp=true"),
            ),
            (
                "ProtectKernelModules",
                vec![ProgramAction::Read("/opt/lib/modules/modules.dep".into())],
                None,
            ),
            (
                "ProtectKernelModules",
                vec![ProgramAction::Read("/opt/modules/modules.dep".into())],
                None,
            ),
        ] {
            let candidates = resolve(&opts, &actions, Path::new("/"), &hardening_opts);
            let candidate = candidates
                .iter()
                .find(|c| c.name == name)
                .map(ToString::to_string);
            assert_eq!(candidate.as_deref(), expected);
        }
    }

    #[test]
    fn resolve_required_paths_below_empty_mount() {
        let root = tempfile::tempdir().unwrap();
        for dir in [
            "var/config",
            "var/system/bin",
            "var/lib",
            "var/firmware",
            "opt",
        ] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        // Unlike those of /usr and /etc, the entry of /efi tolerates a missing path
        for (target, link) in [
            ("/var/config", "etc"),
            ("var/system", "usr"),
            ("/var/firmware", "efi"),
        ] {
            unix::fs::symlink(target, root.path().join(link)).unwrap();
        }
        let (opts, hardening_opts) = test_options_within(
            root.path(),
            &SystemdVersion::new(254, 0),
            &["ProtectSystem", "InaccessiblePaths"],
            HardeningOptions::strict(),
        );
        for (actions, expected) in [
            (
                vec![
                    ProgramAction::Read("/var/config/hostname".into()),
                    ProgramAction::Create("/var/lib/f".into()),
                ],
                vec![
                    "ProtectSystem=full",
                    "InaccessiblePaths=-/opt",
                    "TemporaryFileSystem=/var:ro",
                    "BindReadOnlyPaths=-/var/config -/var/system",
                    "BindPaths=-/var/lib",
                    "PrivateMounts=true",
                ],
            ),
            (
                vec![
                    ProgramAction::Write("/var/config/hostname".into()),
                    ProgramAction::Read("/var/lib/f".into()),
                ],
                vec![
                    "ProtectSystem=true",
                    "InaccessiblePaths=-/opt",
                    "TemporaryFileSystem=/var:ro",
                    "BindReadOnlyPaths=-/var/lib/f -/var/system",
                    "BindPaths=-/var/config/hostname",
                    "PrivateMounts=true",
                ],
            ),
            (
                vec![
                    ProgramAction::Write("/var/system/bin/x".into()),
                    ProgramAction::Read("/var/lib/f".into()),
                ],
                vec![
                    "InaccessiblePaths=-/opt",
                    "TemporaryFileSystem=/var:ro",
                    "BindReadOnlyPaths=-/var/lib/f",
                    "BindPaths=-/var/system/bin/x",
                    "PrivateMounts=true",
                ],
            ),
            (
                vec![ProgramAction::Read("/var/lib/f".into())],
                vec![
                    "ProtectSystem=strict",
                    "InaccessiblePaths=-/opt",
                    "TemporaryFileSystem=/var:ro",
                    "BindReadOnlyPaths=-/var/lib/f",
                    "PrivateMounts=true",
                ],
            ),
            (
                vec![ProgramAction::Create("/opt/f".into())],
                vec!["ProtectSystem=full", "InaccessiblePaths=-/var"],
            ),
        ] {
            assert_eq!(
                resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
                expected
            );
        }
    }

    #[test]
    fn resolve_required_paths_symlink_chain() {
        let root = tempfile::tempdir().unwrap();
        for dir in ["var/config", "var/lib", "opt/b/usr", "srv"] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        for (target, link) in [
            ("/opt/link", "etc"),
            ("/var/config", "opt/link"),
            ("/srv/a/usr", "usr"),
            ("../opt/b", "srv/a"),
        ] {
            unix::fs::symlink(target, root.path().join(link)).unwrap();
        }
        let (opts, hardening_opts) = test_options_within(
            root.path(),
            &SystemdVersion::new(254, 0),
            &["ProtectSystem", "InaccessiblePaths"],
            HardeningOptions::strict(),
        );
        for (actions, expected) in [
            (
                vec![
                    ProgramAction::Read("/opt/f".into()),
                    ProgramAction::Create("/var/lib/f".into()),
                ],
                vec![
                    "ProtectSystem=full",
                    "InaccessiblePaths=-/srv",
                    "TemporaryFileSystem=/opt:ro /var:ro",
                    "BindReadOnlyPaths=-/opt/b/usr -/opt/f -/opt/link -/var/config",
                    "PrivateMounts=true",
                    "BindPaths=-/var/lib",
                ],
            ),
            (
                vec![
                    ProgramAction::Read("/srv/f".into()),
                    ProgramAction::Create("/var/lib/f".into()),
                ],
                vec![
                    "ProtectSystem=full",
                    "InaccessiblePaths=-/opt",
                    "TemporaryFileSystem=/srv:ro /var:ro",
                    "BindReadOnlyPaths=-/srv/a -/srv/f -/var/config",
                    "PrivateMounts=true",
                    "BindPaths=-/var/lib",
                ],
            ),
        ] {
            assert_eq!(
                resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
                expected
            );
        }
    }

    #[test]
    fn resolve_required_path_below_fixed_empty_mount() {
        let root = tempfile::tempdir().unwrap();
        for dir in ["home/config", "var"] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        unix::fs::symlink("/home/config", root.path().join("etc")).unwrap();
        let (opts, hardening_opts) = test_options_within(
            root.path(),
            &SystemdVersion::new(254, 0),
            &["ProtectSystem", "ProtectHome"],
            HardeningOptions::standard(),
        );
        // Without the entry of ProtectSystem=full on /home/config, an empty /home keeps the working directory
        assert_eq!(
            resolve_strings(&opts, &[], Path::new("/home"), &hardening_opts),
            ["ProtectSystem=strict", "ProtectHome=tmpfs"]
        );
        let actions = [ProgramAction::Create("/var/f".into())];
        assert_eq!(
            resolve_strings(&opts, &actions, Path::new("/home"), &hardening_opts),
            ["ProtectSystem=full", "ProtectHome=read-only"]
        );
        // The effects a user manager rebuilds keep their required paths
        let opts = build_options(&OptionContext {
            systemd_version: &SystemdVersion::new(254, 0),
            kernel_version: &KernelVersion::new(6, 4, 0),
            sysctl_state: &sysctl::State::all(),
            instance_kind: &systemd::InstanceKind::User,
            privileges: &ProcessPrivileges {
                root: false,
                no_new_privs: false,
            },
            root: root.path(),
            hardening_opts: &hardening_opts,
            unsandboxed_commands: false,
        });
        assert_eq!(
            resolve_strings(&opts, &actions, Path::new("/home"), &hardening_opts),
            ["ProtectSystem=full", "ProtectHome=read-only"]
        );
    }

    #[test]
    fn resolve_required_path_not_utf8() {
        let root = tempfile::tempdir().unwrap();
        let target = Path::new(OsStr::from_bytes(b"/var/config-\xff"));
        for dir in [
            target.strip_prefix("/").unwrap(),
            Path::new("var/lib"),
            Path::new("opt"),
        ] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        unix::fs::symlink(target, root.path().join("etc")).unwrap();
        let (opts, hardening_opts) = test_options_within(
            root.path(),
            &SystemdVersion::new(254, 0),
            &["ProtectSystem", "InaccessiblePaths"],
            HardeningOptions::strict(),
        );
        // No option value can bind the target of /etc, which leaves /var visible
        let actions = [ProgramAction::Create("/var/lib/f".into())];
        assert_eq!(
            resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
            ["ProtectSystem=full", "InaccessiblePaths=-/opt"]
        );
    }

    #[test]
    fn resolve_private_network() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_strict(&["PrivateNetwork"]);
        let expected = [OptionWithValue {
            name: "PrivateNetwork",
            value: OptionValue::Boolean(true),
        }];
        assert_eq!(
            resolve(&opts, &[], Path::new("/"), &hardening_opts),
            expected
        );
        for action in [
            ProgramAction::HostMountNamespace,
            ProgramAction::AccessNetworkNamespaceEntry,
        ] {
            assert!(resolve(&opts, &[action], Path::new("/"), &hardening_opts).is_empty());
        }
    }

    #[test]
    fn resolve_memory_deny_write_execute() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["MemoryDenyWriteExecute"]);
        let expected = [OptionWithValue {
            name: "MemoryDenyWriteExecute",
            value: OptionValue::Boolean(true),
        }];
        assert_eq!(
            resolve(&opts, &[], Path::new("/"), &hardening_opts),
            expected
        );
        for action in [
            ProgramAction::MakeMemoryExecutable,
            ProgramAction::WriteExecuteMemoryMapping,
        ] {
            assert!(resolve(&opts, &[action], Path::new("/"), &hardening_opts).is_empty());
        }
    }

    #[test]
    fn resolve_system_call_architectures() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["SystemCallArchitectures"]);
        let expected = [OptionWithValue {
            name: "SystemCallArchitectures",
            value: OptionValue::String("native".to_owned()),
        }];
        assert_eq!(
            resolve(&opts, &[], Path::new("/"), &hardening_opts),
            expected
        );
        let actions = [ProgramAction::CompatSyscall];
        assert!(resolve(&opts, &actions, Path::new("/"), &hardening_opts).is_empty());
    }

    #[test]
    fn resolve_restrict_realtime() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["RestrictRealtime"]);
        let expected = [OptionWithValue {
            name: "RestrictRealtime",
            value: OptionValue::Boolean(true),
        }];
        for policy in [
            SchedulingPolicy::Normal,
            SchedulingPolicy::Batch,
            SchedulingPolicy::Idle,
        ] {
            let action = ProgramAction::SetScheduler {
                policy,
                reset_on_fork: false,
            };
            assert_eq!(
                resolve(&opts, &[action], Path::new("/"), &hardening_opts),
                expected
            );
        }
        for action in [
            ProgramAction::SetScheduler {
                policy: SchedulingPolicy::Fifo,
                reset_on_fork: false,
            },
            ProgramAction::SetScheduler {
                policy: SchedulingPolicy::Normal,
                reset_on_fork: true,
            },
            ProgramAction::SetScheduler {
                policy: SchedulingPolicy::Ext,
                reset_on_fork: false,
            },
            ProgramAction::Syscalls(["sched_setattr".into()].into()),
        ] {
            assert!(resolve(&opts, &[action], Path::new("/"), &hardening_opts).is_empty());
        }
    }

    #[test]
    fn resolve_private_devices() {
        let _ = simple_logger::SimpleLogger::new().init();

        let hardening_opts = HardeningOptions {
            systemd_options: Some(vec!["PrivateDevices".to_owned()]),
            ..HardeningOptions::standard()
        };
        let expected = [OptionWithValue {
            name: "PrivateDevices",
            value: OptionValue::Boolean(true),
        }];
        for (instance, systemd_major, privileges) in [
            (systemd::InstanceKind::System, 254, ProcessPrivileges::ROOT),
            (
                systemd::InstanceKind::System,
                257,
                ProcessPrivileges {
                    root: false,
                    no_new_privs: false,
                },
            ),
            (
                systemd::InstanceKind::User,
                257,
                ProcessPrivileges {
                    root: false,
                    no_new_privs: false,
                },
            ),
        ] {
            let opts = build_test_options(systemd_major, &instance, &privileges, &hardening_opts);
            let resolved = |action| resolve(&opts, &[action], Path::new("/"), &hardening_opts);
            for action in [
                ProgramAction::Read("/dev/null".into()),
                ProgramAction::Read("/dev/zero".into()),
                ProgramAction::Read("/dev/full".into()),
                ProgramAction::Read("/dev/random".into()),
                ProgramAction::Read("/dev/urandom".into()),
                ProgramAction::Read("/dev/tty".into()),
                ProgramAction::Read("/dev/ptmx".into()),
                ProgramAction::Read("/dev/log".into()),
                ProgramAction::WriteSpecial("/dev/null".into()),
                ProgramAction::WriteSpecial("/dev/log".into()),
                ProgramAction::Write("/dev/pts/0".into()),
                ProgramAction::Write("/dev/shm".into()),
                ProgramAction::Write("/dev/mqueue".into()),
                ProgramAction::Write("/dev/hugepages".into()),
                ProgramAction::Create("/dev/shm/data".into()),
                ProgramAction::Write("/dev/shm/data".into()),
                ProgramAction::Remove("/dev/shm/data".into()),
                ProgramAction::RequireSameMount("/dev/pts/ptmx".into(), "/dev/pts".into()),
                ProgramAction::RequireSameMount("/dev/log".into(), "/dev".into()),
            ] {
                assert_eq!(resolved(action), expected);
            }
            // The user manager mounts the host's device nodes
            let ptmx_expected: &[_] = match instance {
                systemd::InstanceKind::System => &expected,
                systemd::InstanceKind::User => &[],
            };
            assert_eq!(
                resolved(ProgramAction::RequireSameMount(
                    "/dev/ptmx".into(),
                    "/dev".into()
                )),
                ptmx_expected
            );
            // Writes on the read only /dev outside the host mounts kept below it, and accesses to removed paths
            for action in [
                ProgramAction::Write("/dev".into()),
                ProgramAction::Write("/dev/null".into()),
                ProgramAction::Write("/dev/log".into()),
                ProgramAction::SetAttributes("/dev/null".into()),
                ProgramAction::WriteSpecial("/dev/sda".into()),
                ProgramAction::RemoveAbsentFrom("/dev".into()),
                ProgramAction::Create("/dev/null".into()),
                ProgramAction::Remove("/dev/null".into()),
                ProgramAction::Remove("/dev/shm".into()),
                ProgramAction::Read("/dev/kmsg".into()),
                ProgramAction::Create("/dev/data".into()),
            ] {
                assert!(resolved(action).is_empty());
            }
        }
    }

    #[test]
    fn resolve_inaccessible_paths_pty_allocation() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_strict(&["InaccessiblePaths"]);
        let actions = [
            ProgramAction::Read("/dev/null".into()),
            ProgramAction::Read("/dev/pts/ptmx".into()),
            ProgramAction::RequireSameMount("/dev/pts/ptmx".into(), "/dev/pts".into()),
            ProgramAction::Read("/dev/pts/0".into()),
        ];
        assert_eq!(
            resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
            [
                "InaccessiblePaths=-/etc -/opt -/tmp -/usr -/var",
                "TemporaryFileSystem=/dev:ro",
                "BindReadOnlyPaths=-/dev/null",
                "BindPaths=-/dev/pts",
                "PrivateMounts=true",
            ]
        );
    }

    #[test]
    fn resolve_clock_protections() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) =
            test_options_standard(&["ProtectClock", "CapabilityBoundingSet"]);
        let write = |path: &str| ProgramAction::Write(path.into());
        let set_attributes = |path: &str| ProgramAction::SetAttributes(path.into());
        // Actions, with whether they need CAP_SYS_TIME
        for (action, needs_sys_time) in [
            (ProgramAction::ControlClock, true),
            (write("/dev/rtc0"), false),
            (ProgramAction::WriteSpecial("/dev/rtc0".into()), false),
            (set_attributes("/proc/1234/timens_offsets"), false),
            (
                set_attributes("/sys/devices/virtual/ptp/ptp1/pps_enable"),
                false,
            ),
            (
                set_attributes("/sys/kernel/time/aux_clocks/0/aux_clock_enable"),
                false,
            ),
            (write("/proc/1234/timens_offsets"), true),
            (
                write("/sys/devices/pci0000:00/0000:00:1f.6/ptp/ptp0/pps_enable"),
                true,
            ),
            (write("/sys/devices/virtual/ptp/ptp1/pps_enable"), true),
            (
                write("/sys/kernel/time/aux_clocks/0/aux_clock_enable"),
                true,
            ),
            (write("/proc/1234/uid_map"), false),
            (write("/proc/1234/task/1235/timens_offsets"), false),
            (write("/sys/devices/virtual/ptp/ptp1/period"), false),
            (
                ProgramAction::Read("/proc/1234/timens_offsets".into()),
                false,
            ),
            // A walk staying on one mount, and a creation failing on the existing file
            (
                ProgramAction::RequireSameMount(
                    "/proc/1234".into(),
                    "/proc/1234/timens_offsets".into(),
                ),
                false,
            ),
            (
                ProgramAction::Create("/proc/1234/timens_offsets".into()),
                false,
            ),
        ] {
            let candidates = resolve(&opts, &[action], Path::new("/"), &hardening_opts);
            assert_eq!(
                candidates
                    .iter()
                    .any(|c| c.to_string() == "ProtectClock=true"),
                !needs_sys_time
            );
            assert_eq!(
                candidates
                    .iter()
                    .any(|c| c.to_string().contains("CAP_SYS_TIME")),
                !needs_sys_time
            );
        }
    }

    #[test]
    fn resolve_proc_mount_requirements() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["ProtectProc", "ProcSubset"]);

        for action in [
            ProgramAction::RequireSameMount("/proc".into(), "/proc/1234".into()),
            ProgramAction::RequireNoMountWithin("/proc/1234".into()),
            ProgramAction::RequireSameMount("/proc".into(), "/proc/sys/kernel".into()),
            ProgramAction::RequireNoMountWithin("/proc/sys".into()),
        ] {
            let candidates = resolve(&opts, &[action], Path::new("/"), &hardening_opts);
            assert_eq!(
                candidates
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                ["ProtectProc=ptraceable", "ProcSubset=pid"]
            );
        }
    }

    #[test]
    fn resolve_proc_accesses_without_read() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["ProtectProc", "ProcSubset"]);

        for (path, kept) in [
            ("/proc/1234/comm", "ProcSubset=pid"),
            ("/proc/sys/kernel/hostname", "ProtectProc=ptraceable"),
        ] {
            for access in [
                ProgramAction::Write,
                ProgramAction::Exec,
                ProgramAction::Create,
                ProgramAction::Remove,
            ] {
                let candidates = resolve(
                    &opts,
                    &[access(path.into())],
                    Path::new("/"),
                    &hardening_opts,
                );
                assert_eq!(
                    candidates
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>(),
                    [kept]
                );
            }
        }
    }

    #[test]
    fn resolve_protect_system_remove() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["ProtectSystem"]);

        for (action, expected) in [
            (
                ProgramAction::Remove("/var/cache/whatever".into()),
                "ProtectSystem=full",
            ),
            (
                ProgramAction::RemoveAbsentFrom("/var/cache".into()),
                "ProtectSystem=full",
            ),
            (
                ProgramAction::Remove("/etc/plop.conf".into()),
                "ProtectSystem=true",
            ),
            (
                ProgramAction::RemoveAbsentFrom("/etc".into()),
                "ProtectSystem=true",
            ),
        ] {
            let candidates = resolve(&opts, &[action], Path::new("/"), &hardening_opts);
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].to_string(), expected);
        }
    }

    #[test]
    fn resolve_read_only_paths_remove() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_strict(&["ReadOnlyPaths"]);

        for actions in [
            vec![
                ProgramAction::Write("/var/dir/data".into()),
                ProgramAction::Remove("/var/dir/data".into()),
            ],
            vec![ProgramAction::RemoveAbsentFrom("/var/dir".into())],
        ] {
            let candidates = resolve(&opts, &actions, Path::new("/"), &hardening_opts);
            assert_eq!(candidates.len(), 3);
            assert_eq!(candidates[0].to_string(), "ReadOnlyPaths=-/");
            assert_eq!(candidates[1].to_string(), "ReadWritePaths=-/var/dir");
            assert_eq!(candidates[2].to_string(), "PrivateMounts=true");
        }
    }

    #[test]
    fn resolve_inaccessible_paths_remove() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_strict(&["InaccessiblePaths"]);

        let remove = ProgramAction::Remove("/var/dir/data".into());
        for actions in [
            vec![remove.clone()],
            vec![ProgramAction::Write("/var/dir/data".into()), remove],
            vec![ProgramAction::RemoveAbsentFrom("/var/dir".into())],
        ] {
            assert_eq!(
                resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
                [
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                    "TemporaryFileSystem=/var:ro",
                    "BindPaths=-/var/dir",
                    "PrivateMounts=true",
                ]
            );
        }
    }

    #[test]
    fn resolve_read_only_paths_special_file() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_strict(&["ReadOnlyPaths"]);

        let write = ProgramAction::WriteSpecial("/var/lib/fifo".into());
        let set_attributes = ProgramAction::SetAttributes("/var/lib/fifo".into());
        let writable = [
            "ReadOnlyPaths=-/",
            "ReadWritePaths=-/var/lib/fifo",
            "PrivateMounts=true",
        ];
        for (actions, expected) in [
            (vec![write.clone()], &["ReadOnlyPaths=-/"][..]),
            (vec![set_attributes.clone()], &writable),
            (vec![write.clone(), set_attributes.clone()], &writable),
            (vec![set_attributes, write], &writable),
        ] {
            let candidates: Vec<_> = resolve(&opts, &actions, Path::new("/"), &hardening_opts)
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(candidates, expected);
        }
    }

    #[test]
    fn resolve_inaccessible_paths_special_file() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_strict(&["InaccessiblePaths"]);

        let write = ProgramAction::WriteSpecial("/var/lib/fifo".into());
        let set_attributes = ProgramAction::SetAttributes("/var/lib/fifo".into());
        let writable = [
            "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
            "TemporaryFileSystem=/var:ro",
            "BindPaths=-/var/lib/fifo",
            "PrivateMounts=true",
        ];
        for (actions, expected) in [
            (
                vec![write.clone()],
                [
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                    "TemporaryFileSystem=/var:ro",
                    "BindReadOnlyPaths=-/var/lib/fifo",
                    "PrivateMounts=true",
                ],
            ),
            (vec![set_attributes.clone()], writable),
            (vec![write.clone(), set_attributes.clone()], writable),
            (vec![set_attributes, write], writable),
        ] {
            assert_eq!(
                resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
                expected
            );
        }
    }

    #[test]
    fn resolve_rename_absent_entry() {
        let _ = simple_logger::SimpleLogger::new().init();

        // A rename across two directories failing on an absent entry
        let actions = [
            ProgramAction::RequireSameMount("/var/lib/a".into(), "/var/lib/b".into()),
            ProgramAction::RemoveAbsentFrom("/var/lib/a".into()),
        ];
        for (name, expected) in [
            ("ProtectSystem", &["ProtectSystem=full"][..]),
            (
                "ReadOnlyPaths",
                &[
                    "ReadOnlyPaths=-/",
                    "ReadWritePaths=-/var/lib",
                    "PrivateMounts=true",
                ],
            ),
            (
                "InaccessiblePaths",
                &[
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                    "TemporaryFileSystem=/var:ro",
                    "BindPaths=-/var/lib",
                    "PrivateMounts=true",
                ],
            ),
        ] {
            let (opts, hardening_opts) = test_options_strict(&[name]);
            assert_eq!(
                resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
                expected
            );
        }
    }

    #[test]
    fn resolve_pivot_root() {
        let _ = simple_logger::SimpleLogger::new().init();

        // The new root stays writable and executable
        let actions = [ProgramAction::PivotRoot("/var/lib/jail".into())];
        for (name, expected) in [
            (
                "ReadOnlyPaths",
                &[
                    "ReadOnlyPaths=-/",
                    "ReadWritePaths=-/var/lib/jail",
                    "PrivateMounts=true",
                ][..],
            ),
            (
                "InaccessiblePaths",
                &[
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                    "TemporaryFileSystem=/var:ro",
                    "BindPaths=-/var/lib/jail",
                    "PrivateMounts=true",
                ],
            ),
            (
                "NoExecPaths",
                &[
                    "NoExecPaths=-/",
                    "ExecPaths=-/var/lib/jail",
                    "PrivateMounts=true",
                ],
            ),
        ] {
            let (opts, hardening_opts) = test_options_strict(&[name]);
            assert_eq!(
                resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
                expected
            );
        }
    }

    #[test]
    fn resolve_read_only_paths_symlink_write() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_strict(&["ReadOnlyPaths"]);

        let temp_dir = tempfile::tempdir().unwrap();
        let link = temp_dir.path().join("link");
        unix::fs::symlink("/nonexistent", &link).unwrap();
        let actions = vec![ProgramAction::Write(link)];
        let candidates = resolve(&opts, &actions, Path::new("/"), &hardening_opts);
        assert_eq!(candidates.len(), 3);
        assert_eq!(candidates[0].to_string(), "ReadOnlyPaths=-/");
        assert_eq!(
            candidates[1].to_string(),
            format!("ReadWritePaths=-{}", temp_dir.path().to_str().unwrap())
        );
        assert_eq!(candidates[2].to_string(), "PrivateMounts=true");
    }

    #[test]
    fn resolve_link_same_mount() {
        let _ = simple_logger::SimpleLogger::new().init();

        let link = |old: &str, new: &str| {
            let new = PathBuf::from(new);
            [
                ProgramAction::Read(old.into()),
                ProgramAction::Create(new.clone()),
                ProgramAction::RequireSameMount(old.into(), new.parent().unwrap().to_owned()),
            ]
        };
        let rename_created = [
            ProgramAction::Create("/var/tmp/f".into()),
            ProgramAction::Read("/var/tmp/f".into()),
            ProgramAction::Write("/var/tmp/f".into()),
            ProgramAction::Create("/var/lib/f".into()),
            ProgramAction::Write("/var/lib/f".into()),
            ProgramAction::RequireSameMount("/var/tmp".into(), "/var/lib".into()),
        ];
        let mut link_executed = link("/tmp/tree/bin/tool", "/tmp/tree/old/tool").to_vec();
        link_executed.push(ProgramAction::Exec("/tmp/tree/bin/tool".into()));
        // The exception widened for the executed file's link splits the other link if checked first
        let link_out = link("/tmp/tree/data/f", "/tmp/out/f");
        let link_out_first = [&link_out[..], &link_executed].concat();
        let link_out_last = [&link_executed[..], &link_out].concat();
        for (standard, names, actions, expected) in [
            (
                true,
                &["ProtectSystem"][..],
                &link("/etc/f", "/var/lib/f")[..],
                &["ProtectSystem=true"][..],
            ),
            (true, &["PrivateTmp"], &rename_created, &[]),
            (
                false,
                &["ReadOnlyPaths"],
                &link("/tmp/tree/source/f", "/tmp/tree/destination/f"),
                &[
                    "ReadOnlyPaths=-/",
                    "ReadWritePaths=-/tmp/tree",
                    "PrivateMounts=true",
                ],
            ),
            (
                false,
                &["ReadOnlyPaths"],
                &link("/etc/f", "/var/lib/f"),
                &[],
            ),
            (
                false,
                &["InaccessiblePaths"],
                &link("/tmp/tree/source/f", "/tmp/tree/destination/f"),
                &[
                    "InaccessiblePaths=-/dev -/etc -/opt -/usr -/var",
                    "TemporaryFileSystem=/tmp:ro",
                    "BindPaths=-/tmp/tree",
                    "PrivateMounts=true",
                ],
            ),
            (
                false,
                &["NoExecPaths"],
                &link_executed,
                &[
                    "NoExecPaths=-/",
                    "ExecPaths=-/tmp/tree",
                    "PrivateMounts=true",
                ],
            ),
            (
                false,
                &["NoExecPaths"],
                &link_out_first,
                &["NoExecPaths=-/", "ExecPaths=-/tmp", "PrivateMounts=true"],
            ),
            (
                false,
                &["NoExecPaths"],
                &link_out_last,
                &["NoExecPaths=-/", "ExecPaths=-/tmp", "PrivateMounts=true"],
            ),
        ] {
            let (opts, hardening_opts) = if standard {
                test_options_standard(names)
            } else {
                test_options_strict(names)
            };
            assert_eq!(
                resolve_strings(&opts, actions, Path::new("/"), &hardening_opts),
                expected
            );
        }
    }

    #[test]
    fn resolve_rename_carries_mounts() {
        let _ = simple_logger::SimpleLogger::new().init();

        let rename = |old: &str, new: &str| {
            let new = PathBuf::from(new);
            vec![
                ProgramAction::Read(old.into()),
                ProgramAction::Remove(old.into()),
                ProgramAction::Create(new.clone()),
                ProgramAction::RequireNoMountWithin(old.into()),
                ProgramAction::RequireSameMount(new.clone(), new.parent().unwrap().to_owned()),
            ]
        };
        let exec = ProgramAction::Exec("/tmp/tree/old/tool".into());
        let rename_tree = rename("/tmp/tree/old", "/tmp/tree/new");
        let exec_paths = [
            "NoExecPaths=-/",
            "ExecPaths=-/tmp/tree",
            "PrivateMounts=true",
        ];
        for (standard, name, actions, expected) in [
            // The exception for a file executed below the renamed directory, before or after the rename, would move
            // with it
            (
                false,
                "NoExecPaths",
                [&[exec.clone()][..], &rename_tree].concat(),
                &exec_paths[..],
            ),
            (
                false,
                "NoExecPaths",
                [&rename_tree[..], &[exec]].concat(),
                &exec_paths,
            ),
            // Built-in mounts below the renamed directory would move with it
            (true, "PrivateTmp", rename("/var", "/var.old"), &[]),
            (
                true,
                "PrivateTmp",
                rename("/var/lib", "/var/lib.old"),
                &["PrivateTmp=true"],
            ),
            (
                true,
                "ProtectKernelModules",
                rename("/usr/lib", "/usr/lib.old"),
                &[],
            ),
            (
                true,
                "ProtectKernelModules",
                rename("/usr/share", "/usr/share.old"),
                &["ProtectKernelModules=true"],
            ),
            (
                true,
                "ProtectControlGroups",
                rename("/sys/fs", "/sys/fs.old"),
                &[],
            ),
            (
                true,
                "ProtectControlGroups",
                rename("/sys/kernel", "/sys/kernel.old"),
                &["ProtectControlGroups=true"],
            ),
        ] {
            let (opts, hardening_opts) = if standard {
                test_options_standard(&[name])
            } else {
                test_options_strict(&[name])
            };
            assert_eq!(
                resolve(&opts, &actions, Path::new("/"), &hardening_opts)
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }

    #[test]
    fn resolve_inaccessible_paths() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_strict(&["InaccessiblePaths"]);

        let writable = [
            "InaccessiblePaths=-/dev -/etc -/opt -/tmp",
            "TemporaryFileSystem=/usr:ro /var:ro",
            "BindReadOnlyPaths=-/usr/bin/prog",
            "PrivateMounts=true",
            "BindPaths=-/var/data",
        ];
        for (actions, expected) in [
            (
                vec![ProgramAction::Read("/usr".into())],
                ["InaccessiblePaths=-/dev -/etc -/opt -/tmp -/var"].as_slice(),
            ),
            (
                vec![ProgramAction::Read("/".into())],
                &["InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr -/var"],
            ),
            (
                vec![ProgramAction::Read("/var/data".into())],
                &[
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                    "TemporaryFileSystem=/var:ro",
                    "BindReadOnlyPaths=-/var/data",
                    "PrivateMounts=true",
                ],
            ),
            (
                vec![
                    ProgramAction::Exec("/usr/bin/prog".into()),
                    ProgramAction::Read("/var/data".into()),
                ],
                &[
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp",
                    "TemporaryFileSystem=/usr:ro /var:ro",
                    "BindReadOnlyPaths=-/usr/bin/prog -/var/data",
                    "PrivateMounts=true",
                ],
            ),
            (
                vec![
                    ProgramAction::Exec("/usr/bin/prog".into()),
                    ProgramAction::Write("/var/data".into()),
                ],
                &writable,
            ),
            (
                vec![
                    ProgramAction::Exec("/usr/bin/prog".into()),
                    ProgramAction::Create("/var/data".into()),
                    ProgramAction::Write("/var/data".into()),
                ],
                &[
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp",
                    "TemporaryFileSystem=/usr:ro",
                    "BindReadOnlyPaths=-/usr/bin/prog",
                    "PrivateMounts=true",
                ],
            ),
            (
                vec![
                    ProgramAction::Exec("/usr/bin/prog".into()),
                    ProgramAction::Create("/var/dir/data".into()),
                    ProgramAction::Write("/var/dir/data".into()),
                ],
                &[
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp",
                    "TemporaryFileSystem=/usr:ro /var:ro",
                    "BindReadOnlyPaths=-/usr/bin/prog",
                    "PrivateMounts=true",
                    "BindPaths=-/var/dir",
                ],
            ),
            (
                vec![
                    ProgramAction::Exec("/usr/bin/prog".into()),
                    ProgramAction::Read("/var/data".into()),
                    ProgramAction::Write("/var/data".into()),
                ],
                &writable,
            ),
        ] {
            assert_eq!(
                resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
                expected
            );
        }
    }

    #[test]
    fn resolve_inaccessible_paths_root_entry_created() {
        let _ = simple_logger::SimpleLogger::new().init();

        // The mount points of other options stay visible when an entry is created directly in the root
        let root = tempfile::tempdir().unwrap();
        for dir in ["etc", "usr"] {
            fs::create_dir(root.path().join(dir)).unwrap();
        }
        // The created entry exists when options are generated after profiling
        fs::write(root.path().join("x"), []).unwrap();
        let (opts, hardening_opts) = test_options_within(
            root.path(),
            &SystemdVersion::new(254, 0),
            &["ProtectSystem", "InaccessiblePaths"],
            HardeningOptions::strict(),
        );
        assert_eq!(
            resolve_strings(&opts, &[], Path::new("/"), &hardening_opts),
            ["ProtectSystem=strict", "InaccessiblePaths=-/etc -/usr -/x"]
        );
        let actions = [
            ProgramAction::Read("/usr/bin/prog".into()),
            ProgramAction::Create("/x".into()),
            ProgramAction::Write("/x".into()),
            ProgramAction::Exec("/x".into()),
        ];
        assert_eq!(
            resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
            [
                "ProtectSystem=full",
                "InaccessiblePaths=-/etc",
                "TemporaryFileSystem=/usr:ro",
                "BindReadOnlyPaths=-/usr/bin/prog",
                "PrivateMounts=true",
            ]
        );
    }

    #[test]
    fn resolve_inaccessible_paths_every_entry_accessed() {
        let _ = simple_logger::SimpleLogger::new().init();

        // Every entry of the root gets its own empty mount, leaving none to hide
        let (opts, hardening_opts) = test_options_strict(&["InaccessiblePaths"]);
        let actions: Vec<_> = ["dev", "etc", "opt", "tmp", "usr", "var"]
            .iter()
            .map(|d| ProgramAction::Read(Path::new("/").join(d).join("f")))
            .collect();
        let mut expected = vec![
            "TemporaryFileSystem=/dev:ro /etc:ro /opt:ro /tmp:ro /usr:ro /var:ro",
            "BindReadOnlyPaths=-/dev/f -/etc/f -/opt/f -/tmp/f -/usr/f -/var/f",
            "PrivateMounts=true",
        ];
        assert_eq!(
            resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
            expected
        );
        let user_opts = build_test_options(
            252,
            &systemd::InstanceKind::User,
            &ProcessPrivileges::ROOT,
            &hardening_opts,
        );
        expected.push("PrivateUsers=true");
        assert_eq!(
            resolve_strings(&user_opts, &actions, Path::new("/"), &hardening_opts),
            expected
        );
    }

    #[test]
    fn resolve_path_values_unit_file_syntax() {
        // Exceptions holding characters of the unit file syntax are escaped
        let paths = ["/var/a b", "/var/c:d", "/var/e\\f", "/var/g%h", "/var/i "];
        for (name, action, expected) in [
            (
                "ReadOnlyPaths",
                ProgramAction::Write as fn(PathBuf) -> ProgramAction,
                vec![
                    "ReadOnlyPaths=-/",
                    r#"ReadWritePaths="-/var/a b" "-/var/c\:d" "-/var/e\\f" -/var/g%%h "-/var/i ""#,
                    "PrivateMounts=true",
                ],
            ),
            (
                "NoExecPaths",
                ProgramAction::Exec,
                vec![
                    "NoExecPaths=-/",
                    r#"ExecPaths="-/var/a b" "-/var/c\:d" "-/var/e\\f" -/var/g%%h "-/var/i ""#,
                    "PrivateMounts=true",
                ],
            ),
            (
                "InaccessiblePaths",
                ProgramAction::Read,
                vec![
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                    "TemporaryFileSystem=/var:ro",
                    r#"BindReadOnlyPaths="-/var/a b" "-/var/c\:d" "-/var/e\\f" -/var/g%%h "-/var/i ""#,
                    "PrivateMounts=true",
                ],
            ),
        ] {
            let (opts, hardening_opts) = test_options_strict(&[name]);
            let actions: Vec<_> = paths.iter().map(|p| action(p.into())).collect();
            assert_eq!(
                resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
                expected
            );
        }
    }

    #[test]
    fn resolve_exceptions_refused() {
        // An exception for a path with characters unsupported in option values leaves the value needing one out
        for path in [
            OsStr::from_bytes(b"/var/\xff"),
            OsStr::new("/var/a\nb"),
            OsStr::new("/var/a\tb"),
            OsStr::new("/var/a'b"),
            OsStr::new("/var/a\"b"),
        ] {
            for (name, action, expected) in [
                ("ReadOnlyPaths", ProgramAction::Write(path.into()), vec![]),
                ("NoExecPaths", ProgramAction::Exec(path.into()), vec![]),
                (
                    "InaccessiblePaths",
                    ProgramAction::Read(path.into()),
                    vec!["InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr"],
                ),
            ] {
                let (opts, hardening_opts) = test_options_strict(&[name]);
                assert_eq!(
                    resolve_strings(&opts, &[action], Path::new("/"), &hardening_opts),
                    expected
                );
            }
        }
    }

    #[test]
    fn resolve_create_unsupported_filename() {
        // Creating a file whose name holds unsupported characters needs an exception for its directory only, quoted
        // with `%` doubled
        let action = ProgramAction::Create("/var/a %n/f'".into());
        for (name, expected) in [
            (
                "ReadOnlyPaths",
                vec![
                    "ReadOnlyPaths=-/",
                    r#"ReadWritePaths="-/var/a %%n""#,
                    "PrivateMounts=true",
                ],
            ),
            (
                "InaccessiblePaths",
                vec![
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                    "TemporaryFileSystem=/var:ro",
                    r#"BindPaths="-/var/a %%n""#,
                    "PrivateMounts=true",
                ],
            ),
        ] {
            let (opts, hardening_opts) = test_options_strict(&[name]);
            assert_eq!(
                resolve_strings(
                    &opts,
                    slice::from_ref(&action),
                    Path::new("/"),
                    &hardening_opts
                ),
                expected
            );
        }
    }

    #[test]
    fn resolve_inaccessible_paths_root_entry_unit_file_syntax() {
        // A root entry is hidden under any name supported in option values, and gets an empty mount unless its
        // name holds `:` or `\`
        let root = tempfile::tempdir().unwrap();
        for name in ["a b", "c:d", "e\\f", "usr"] {
            fs::create_dir(root.path().join(name)).unwrap();
        }
        let (opts, hardening_opts) = test_options_within(
            root.path(),
            &SystemdVersion::new(254, 0),
            &["InaccessiblePaths"],
            HardeningOptions::strict(),
        );
        assert_eq!(
            resolve_strings(&opts, &[], Path::new("/"), &hardening_opts),
            [r#"InaccessiblePaths="-/a b" "-/c\:d" "-/e\\f" -/usr"#]
        );
        let actions: Vec<_> = ["/a b/f", "/c:d/f", "/e\\f/f"]
            .into_iter()
            .map(|p| ProgramAction::Read(p.into()))
            .collect();
        assert_eq!(
            resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
            [
                "InaccessiblePaths=-/usr",
                r#"TemporaryFileSystem="/a b:ro""#,
                r#"BindReadOnlyPaths="-/a b/f""#,
                "PrivateMounts=true",
            ]
        );
    }

    #[test]
    fn resolve_inaccessible_paths_root_entry_refused() {
        let _ = simple_logger::SimpleLogger::new().init();

        // An entry of the root whose name holds characters unsupported in option values leaves no value
        for name in [
            OsStr::from_bytes(b"\xff"),
            OsStr::new("a\nb"),
            OsStr::new("a'b"),
        ] {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir(root.path().join("usr")).unwrap();
            fs::create_dir(root.path().join(name)).unwrap();
            let (opts, hardening_opts) = test_options_within(
                root.path(),
                &SystemdVersion::new(254, 0),
                &["InaccessiblePaths"],
                HardeningOptions::strict(),
            );
            assert!(resolve(&opts, &[], Path::new("/"), &hardening_opts).is_empty());
        }
    }

    #[test]
    fn resolve_working_directory() {
        let _ = simple_logger::SimpleLogger::new().init();

        // The base of an empty mount exists, unlike the paths below it, and kernel API file systems are refused
        let (opts, hardening_opts) = test_options_standard(&["ProtectHome", "PrivateTmp"]);
        for (dir, expected) in [
            ("/", ["ProtectHome=true", "PrivateTmp=true"].as_slice()),
            ("/var/lib/app", &["ProtectHome=true", "PrivateTmp=true"]),
            ("/tmp", &["ProtectHome=true", "PrivateTmp=true"]),
            ("/home", &["ProtectHome=tmpfs", "PrivateTmp=true"]),
            ("/home/user", &["ProtectHome=read-only", "PrivateTmp=true"]),
            ("/tmp/app", &["ProtectHome=true"]),
            ("/dev/shm", &[]),
            ("/proc", &[]),
            ("/sys", &[]),
            ("/device", &["ProtectHome=true", "PrivateTmp=true"]),
        ] {
            let candidates: Vec<_> = resolve(&opts, &[], Path::new(dir), &hardening_opts)
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(candidates, expected);
        }

        // An exception mounted at or below the directory keeps it, unless no action shows its host entry exists
        let (opts, hardening_opts) = test_options_strict(&["InaccessiblePaths"]);
        for (dirs, actions, expected) in [
            (
                ["/"].as_slice(),
                vec![],
                ["InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr -/var"].as_slice(),
            ),
            (
                &["/var/lib/app"],
                vec![],
                &[
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                    "TemporaryFileSystem=/var:ro",
                    "BindReadOnlyPaths=-/var/lib/app",
                    "PrivateMounts=true",
                ],
            ),
            (
                &["/var/lib/app", "/var/lib", "/var/lib/app/conf/sub"],
                vec![ProgramAction::Read("/var/lib/app/conf".into())],
                &[
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                    "TemporaryFileSystem=/var:ro",
                    "BindReadOnlyPaths=-/var/lib/app/conf",
                    "PrivateMounts=true",
                ],
            ),
            (
                &["/var/lib/app"],
                vec![ProgramAction::RemoveAbsentFrom("/var/lib/app/cache".into())],
                &[
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                    "TemporaryFileSystem=/var:ro",
                    "BindReadOnlyPaths=-/var/lib/app",
                    "BindPaths=-/var/lib/app/cache",
                    "PrivateMounts=true",
                ],
            ),
            (
                &["/var/lib/app"],
                vec![ProgramAction::Create("/var/lib/app/data/new".into())],
                &[
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                    "TemporaryFileSystem=/var:ro",
                    "BindPaths=-/var/lib/app/data",
                    "PrivateMounts=true",
                ],
            ),
            (
                &["/var/a'b", "/var/a\nb", "/var/a\u{85}b"],
                vec![],
                &["InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr"],
            ),
        ] {
            for dir in dirs {
                assert_eq!(
                    resolve_strings(&opts, &actions, Path::new(dir), &hardening_opts),
                    expected
                );
            }
        }
        assert!(resolve(&opts, &[], Path::new("/dev/shm"), &hardening_opts).is_empty());
        // A directory directly under the root leaves the value hiding it for an empty mount
        assert_eq!(
            resolve_strings(&opts, &[], Path::new("/usr"), &hardening_opts),
            [
                "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/var",
                "TemporaryFileSystem=/usr:ro",
                "PrivateMounts=true",
            ]
        );
    }

    /// Resolve the named options with a merge threshold of 2, and format them
    fn resolve_merged_paths(names: &[&str], actions: &[ProgramAction]) -> Vec<String> {
        let (opts, hardening_opts) = test_options_strict(names);
        let hardening_opts = HardeningOptions {
            merge_paths_threshold: NonZeroUsize::new(2).unwrap(),
            ..hardening_opts
        };
        resolve_strings(&opts, actions, Path::new("/"), &hardening_opts)
    }

    #[test]
    fn resolve_merge_paths_ro_exception_writable_base() {
        let _ = simple_logger::SimpleLogger::new().init();

        let actions = [
            ProgramAction::Read("/etc/a".into()),
            ProgramAction::Read("/etc/b".into()),
            ProgramAction::Read("/usr/c".into()),
            ProgramAction::Read("/tmp/src".into()),
            ProgramAction::Create("/tmp/dst".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["ReadOnlyPaths", "InaccessiblePaths"], &actions),
            [
                "ReadOnlyPaths=-/",
                "ReadWritePaths=-/tmp",
                "PrivateMounts=true",
                "InaccessiblePaths=-/dev -/opt -/var",
                "TemporaryFileSystem=/etc:ro /usr:ro",
                "BindReadOnlyPaths=-/etc -/tmp/src -/usr",
                "TemporaryFileSystem=/tmp",
            ]
        );
    }

    #[test]
    fn resolve_merge_paths_rw_exceptions_ro_base() {
        let _ = simple_logger::SimpleLogger::new().init();

        let actions = [
            ProgramAction::Create("/tmp/a/1/f".into()),
            ProgramAction::Create("/tmp/a/2/f".into()),
            ProgramAction::Create("/tmp/a/3/f".into()),
            ProgramAction::Create("/tmp/b/1/f".into()),
            ProgramAction::Create("/tmp/c/1/f".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["ReadOnlyPaths", "InaccessiblePaths"], &actions),
            [
                "ReadOnlyPaths=-/",
                "ReadWritePaths=-/tmp/a -/tmp/b -/tmp/c",
                "PrivateMounts=true",
                "InaccessiblePaths=-/dev -/etc -/opt -/usr -/var",
                "TemporaryFileSystem=/tmp:ro",
                "BindPaths=-/tmp/a -/tmp/b -/tmp/c",
            ]
        );
    }

    #[test]
    fn resolve_merge_paths_rw_exceptions_ro_exception() {
        let _ = simple_logger::SimpleLogger::new().init();

        let actions = [
            ProgramAction::Read("/tmp/d".into()),
            ProgramAction::Create("/tmp/d/1/f".into()),
            ProgramAction::Create("/tmp/d/2/f".into()),
            ProgramAction::Create("/tmp/d/3/f".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["ReadOnlyPaths", "InaccessiblePaths"], &actions),
            [
                "ReadOnlyPaths=-/",
                "ReadWritePaths=-/tmp/d/1 -/tmp/d/2 -/tmp/d/3",
                "PrivateMounts=true",
                "InaccessiblePaths=-/dev -/etc -/opt -/usr -/var",
                "TemporaryFileSystem=/tmp:ro",
                "BindReadOnlyPaths=-/tmp/d",
                "BindPaths=-/tmp/d/1 -/tmp/d/2 -/tmp/d/3",
            ]
        );
    }

    #[test]
    fn resolve_merge_paths_rw_exceptions_ro_exception_ancestor() {
        let _ = simple_logger::SimpleLogger::new().init();

        let actions = [
            ProgramAction::Read("/tmp/d".into()),
            ProgramAction::Create("/tmp/f".into()),
            ProgramAction::Create("/tmp/d/1/f".into()),
            ProgramAction::Create("/tmp/e/1/f".into()),
            ProgramAction::Create("/tmp/e/2/f".into()),
            ProgramAction::Create("/tmp/g/1/f".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["ReadOnlyPaths", "InaccessiblePaths"], &actions),
            [
                "ReadOnlyPaths=-/",
                "ReadWritePaths=-/tmp",
                "PrivateMounts=true",
                "InaccessiblePaths=-/dev -/etc -/opt -/usr -/var",
                "TemporaryFileSystem=/tmp",
                "BindReadOnlyPaths=-/tmp/d",
                "BindPaths=-/tmp/d/1 -/tmp/e -/tmp/g",
            ]
        );
    }

    #[test]
    fn resolve_merge_paths_ro_exceptions_under_merged_rw_exceptions() {
        let _ = simple_logger::SimpleLogger::new().init();

        let actions = [
            ProgramAction::Read("/tmp/d/x".into()),
            ProgramAction::Create("/tmp/f".into()),
            ProgramAction::Read("/tmp/d/y".into()),
            ProgramAction::Read("/tmp/d/z".into()),
            ProgramAction::Create("/tmp/d/1/f".into()),
            ProgramAction::Create("/tmp/e/1/f".into()),
            ProgramAction::Create("/tmp/e/2/f".into()),
            ProgramAction::Create("/tmp/g/1/f".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["ReadOnlyPaths", "InaccessiblePaths"], &actions),
            [
                "ReadOnlyPaths=-/",
                "ReadWritePaths=-/tmp",
                "PrivateMounts=true",
                "InaccessiblePaths=-/dev -/etc -/opt -/usr -/var",
                "TemporaryFileSystem=/tmp",
                "BindReadOnlyPaths=-/tmp/d/x -/tmp/d/y -/tmp/d/z",
                "BindPaths=-/tmp",
            ]
        );
    }

    #[test]
    fn resolve_merge_paths_ro_exceptions_above_merged_rw_exceptions() {
        let _ = simple_logger::SimpleLogger::new().init();

        let actions = [
            ProgramAction::Read("/tmp/s/a".into()),
            ProgramAction::Read("/tmp/s/b".into()),
            ProgramAction::Read("/tmp/s/c".into()),
            ProgramAction::Create("/tmp/s/d/1/f".into()),
            ProgramAction::Create("/tmp/s/d/2/f".into()),
            ProgramAction::Create("/tmp/s/d/3/f".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["ReadOnlyPaths", "InaccessiblePaths"], &actions),
            [
                "ReadOnlyPaths=-/",
                "ReadWritePaths=-/tmp/s/d",
                "PrivateMounts=true",
                "InaccessiblePaths=-/dev -/etc -/opt -/usr -/var",
                "TemporaryFileSystem=/tmp:ro",
                "BindReadOnlyPaths=-/tmp/s",
                "BindPaths=-/tmp/s/d",
            ]
        );
    }

    #[test]
    fn resolve_merge_paths_exec_exceptions() {
        let _ = simple_logger::SimpleLogger::new().init();

        let actions = [
            ProgramAction::Exec("/usr/x/a".into()),
            ProgramAction::Exec("/usr/x/b".into()),
            ProgramAction::Exec("/usr/x/c".into()),
            ProgramAction::Create("/usr/x/new".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["ReadOnlyPaths", "NoExecPaths"], &actions),
            [
                "ReadOnlyPaths=-/",
                "ReadWritePaths=-/usr/x",
                "PrivateMounts=true",
                "NoExecPaths=-/",
                "ExecPaths=-/usr/x",
            ]
        );
    }

    #[test]
    fn resolve_merge_paths_exec_exceptions_protected() {
        let _ = simple_logger::SimpleLogger::new().init();

        let actions = [
            ProgramAction::Exec("/usr/bin/a".into()),
            ProgramAction::Exec("/usr/lib/b".into()),
            ProgramAction::Exec("/usr/libexec/c".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["NoExecPaths"], &actions),
            [
                "NoExecPaths=-/",
                "ExecPaths=-/usr/bin/a -/usr/lib/b -/usr/libexec/c",
                "PrivateMounts=true",
            ]
        );
    }

    #[test]
    fn resolve_exec_exception_protected_same_mount() {
        let _ = simple_logger::SimpleLogger::new().init();

        for path in [
            "/usr",
            "/boot",
            "/efi",
            "/lib",
            "/lib64",
            "/bin",
            "/sbin",
            "/etc",
            "/home",
            "/root",
            "/run/user",
        ] {
            let path = Path::new(path);
            let actions = [
                ProgramAction::Exec(path.join("lib/x")),
                ProgramAction::RequireSameMount(path.into(), path.join("lib/x")),
            ];
            assert_eq!(
                resolve_merged_paths(&["NoExecPaths"], &actions),
                Vec::<String>::new()
            );
        }
    }

    #[test]
    fn resolve_merge_paths_same_mount() {
        let _ = simple_logger::SimpleLogger::new().init();

        let actions = [
            ProgramAction::Exec("/tmp/tree/source/a".into()),
            ProgramAction::Exec("/tmp/tree/source/b".into()),
            ProgramAction::Exec("/tmp/tree/source/c".into()),
            ProgramAction::Read("/tmp/tree/source/f".into()),
            ProgramAction::Create("/tmp/tree/destination/f".into()),
            ProgramAction::RequireSameMount(
                "/tmp/tree/source/f".into(),
                "/tmp/tree/destination".into(),
            ),
        ];
        assert_eq!(
            resolve_merged_paths(&["ReadOnlyPaths", "NoExecPaths"], &actions),
            [
                "ReadOnlyPaths=-/",
                "ReadWritePaths=-/tmp/tree",
                "PrivateMounts=true",
                "NoExecPaths=-/",
                "ExecPaths=-/tmp/tree",
            ]
        );
    }

    #[test]
    fn resolve_merge_bind_paths_same_mount() {
        let _ = simple_logger::SimpleLogger::new().init();

        for (access, expected) in [
            (
                ProgramAction::Read as fn(PathBuf) -> ProgramAction,
                "BindReadOnlyPaths=-/var/tree/source/a -/var/tree/source/b -/var/tree/source/c",
            ),
            (ProgramAction::Write, "BindPaths=-/var"),
        ] {
            let mut actions: Vec<_> = ["a", "b", "c"]
                .iter()
                .map(|n| access(Path::new("/var/tree/source").join(n)))
                .collect();
            actions.extend(
                [
                    "/var/tree",
                    "/var/tree/source",
                    "/var/out",
                    "/var/tree/source/f",
                    "/var/out/f",
                ]
                .map(|p| ProgramAction::Create(p.into())),
            );
            actions.push(ProgramAction::RequireSameMount(
                "/var/tree/source/f".into(),
                "/var/out".into(),
            ));
            assert_eq!(
                resolve_merged_paths(&["InaccessiblePaths"], &actions),
                [
                    "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                    "TemporaryFileSystem=/var",
                    expected,
                    "PrivateMounts=true",
                ]
            );
        }
    }

    #[test]
    fn resolve_link_same_mount_ro_exception() {
        let _ = simple_logger::SimpleLogger::new().init();

        let actions = [
            ProgramAction::Read("/tmp/source".into()),
            ProgramAction::Create("/tmp/link".into()),
            ProgramAction::RequireSameMount("/tmp/source".into(), "/tmp".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["InaccessiblePaths"], &actions),
            ["InaccessiblePaths=-/dev -/etc -/opt -/usr -/var"]
        );
    }

    #[test]
    fn resolve_inaccessible_paths_existing_entry_created() {
        let _ = simple_logger::SimpleLogger::new().init();

        // An entry read before its creation exists, and is mounted when it still does
        let actions = [
            ProgramAction::Read("/tmp/data".into()),
            ProgramAction::Create("/tmp/data".into()),
            ProgramAction::Write("/tmp/data".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["InaccessiblePaths"], &actions),
            [
                "InaccessiblePaths=-/dev -/etc -/opt -/usr -/var",
                "TemporaryFileSystem=/tmp",
                "BindPaths=-/tmp/data",
                "PrivateMounts=true"
            ]
        );

        let actions = [
            ProgramAction::Read("/tmp/lock".into()),
            ProgramAction::Create("/tmp/lock".into()),
            ProgramAction::Write("/tmp/lock".into()),
            ProgramAction::Remove("/tmp/lock".into()),
            ProgramAction::Create("/tmp/lock".into()),
            ProgramAction::Write("/tmp/lock".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["InaccessiblePaths"], &actions),
            ["InaccessiblePaths=-/dev -/etc -/opt -/usr -/var"]
        );

        let actions = [
            ProgramAction::Read("/tmp/dir".into()),
            ProgramAction::Create("/tmp/dir".into()),
            ProgramAction::Create("/tmp/dir/file".into()),
            ProgramAction::Write("/tmp/dir/file".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["InaccessiblePaths"], &actions),
            [
                "InaccessiblePaths=-/dev -/etc -/opt -/usr -/var",
                "TemporaryFileSystem=/tmp",
                "BindPaths=-/tmp/dir",
                "PrivateMounts=true"
            ]
        );

        // A failing removal from a directory does not show it exists
        let actions = [
            ProgramAction::RemoveAbsentFrom("/tmp/dir".into()),
            ProgramAction::Create("/tmp/dir".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["InaccessiblePaths"], &actions),
            ["InaccessiblePaths=-/dev -/etc -/opt -/usr -/var"]
        );

        // An entry read below a directory created on the base was created outside the trace, away from the host
        let actions = [
            ProgramAction::Read("/tmp/existing".into()),
            ProgramAction::Create("/tmp/dir".into()),
            ProgramAction::Read("/tmp/dir/file".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["InaccessiblePaths"], &actions),
            ["InaccessiblePaths=-/dev -/etc -/opt -/usr -/var"]
        );
    }

    #[test]
    fn resolve_inaccessible_paths_unix_socket_bind() {
        let _ = simple_logger::SimpleLogger::new().init();

        let read_tmp = ProgramAction::Read("/tmp/existing".into());
        let host_options = [
            "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
            "TemporaryFileSystem=/var:ro",
            "BindPaths=-/var/lib/app",
            "PrivateMounts=true",
        ];
        for (sock, prev_actions, expected) in [
            // A socket bound on the empty base, or in a directory created on it, is out of reach of the host
            (
                "/tmp/sock",
                vec![read_tmp.clone()],
                &["InaccessiblePaths=-/dev -/etc -/opt -/usr -/var"][..],
            ),
            (
                "/tmp/dir/sock",
                vec![read_tmp, ProgramAction::Create("/tmp/dir".into())],
                &["InaccessiblePaths=-/dev -/etc -/opt -/usr -/var"],
            ),
            // A socket bound in a host directory
            ("/var/lib/app/sock", vec![], &host_options),
        ] {
            let mut actions = prev_actions;
            actions.extend([
                ProgramAction::Create(sock.into()),
                ProgramAction::BindUnixSocket(sock.into()),
            ]);
            assert_eq!(
                resolve_merged_paths(&["InaccessiblePaths"], &actions),
                expected
            );
        }
    }

    #[test]
    fn resolve_inaccessible_paths_created_by_other_command() {
        let _ = simple_logger::SimpleLogger::new().init();

        for access in [
            ProgramAction::Read("/tmp/data".into()),
            ProgramAction::Write("/tmp/data".into()),
            ProgramAction::Exec("/tmp/data".into()),
            ProgramAction::Remove("/tmp/data".into()),
            ProgramAction::Create("/tmp/data/file".into()),
            ProgramAction::Read("/tmp/data/file".into()),
        ] {
            let mut actions = vec![
                ProgramAction::CommandStart,
                ProgramAction::Read("/tmp/existing".into()),
                ProgramAction::Create("/tmp/data".into()),
                ProgramAction::Create("/tmp/data/file".into()),
                access,
            ];
            assert_eq!(
                resolve_merged_paths(&["InaccessiblePaths"], &actions),
                [
                    "InaccessiblePaths=-/dev -/etc -/opt -/usr -/var",
                    "TemporaryFileSystem=/tmp",
                    "BindReadOnlyPaths=-/tmp/existing",
                    "PrivateMounts=true"
                ]
            );
            actions.insert(actions.len() - 1, ProgramAction::CommandStart);
            assert_eq!(
                resolve_merged_paths(&["InaccessiblePaths"], &actions),
                ["InaccessiblePaths=-/dev -/etc -/opt -/usr -/var"]
            );
            // A creation may open the entry of the earlier command
            actions.insert(actions.len() - 1, ProgramAction::Create("/tmp/data".into()));
            assert_eq!(
                resolve_merged_paths(&["InaccessiblePaths"], &actions),
                ["InaccessiblePaths=-/dev -/etc -/opt -/usr -/var"]
            );
        }

        // An entry read before its creation exists on the host
        let actions = [
            ProgramAction::CommandStart,
            ProgramAction::Read("/tmp/data".into()),
            ProgramAction::Create("/tmp/data".into()),
            ProgramAction::CommandStart,
            ProgramAction::Write("/tmp/data".into()),
            ProgramAction::Read("/tmp/data".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["InaccessiblePaths"], &actions),
            [
                "InaccessiblePaths=-/dev -/etc -/opt -/usr -/var",
                "TemporaryFileSystem=/tmp",
                "BindPaths=-/tmp/data",
                "PrivateMounts=true"
            ]
        );

        // A creation elsewhere on the base by an earlier command keeps the host entries
        let actions = [
            ProgramAction::CommandStart,
            ProgramAction::Read("/tmp/existing".into()),
            ProgramAction::Create("/tmp/unrelated".into()),
            ProgramAction::CommandStart,
            ProgramAction::Write("/tmp/existing".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["InaccessiblePaths"], &actions),
            [
                "InaccessiblePaths=-/dev -/etc -/opt -/usr -/var",
                "TemporaryFileSystem=/tmp",
                "BindPaths=-/tmp/existing",
                "PrivateMounts=true"
            ]
        );

        // An entry created in an existing directory is on the host
        let actions = [
            ProgramAction::CommandStart,
            ProgramAction::Create("/var/lib/app/data".into()),
            ProgramAction::CommandStart,
            ProgramAction::Read("/var/lib/app/data".into()),
            ProgramAction::Remove("/var/lib/app/data".into()),
        ];
        assert_eq!(
            resolve_merged_paths(&["InaccessiblePaths"], &actions),
            [
                "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
                "TemporaryFileSystem=/var:ro",
                "BindPaths=-/var/lib/app",
                "PrivateMounts=true"
            ]
        );

        // An entry another command accesses exists at service start only if its creating command accessed it before
        let app_dir = [
            "InaccessiblePaths=-/dev -/etc -/opt -/tmp -/usr",
            "TemporaryFileSystem=/var:ro",
            "BindPaths=-/var/lib/app",
            "PrivateMounts=true",
        ];
        for (actions, expected) in [
            (
                vec![
                    ProgramAction::CommandStart,
                    ProgramAction::Read("/tmp/data".into()),
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/tmp/data".into()),
                    ProgramAction::Write("/tmp/data".into()),
                ],
                &["InaccessiblePaths=-/dev -/etc -/opt -/usr -/var"][..],
            ),
            (
                vec![
                    ProgramAction::CommandStart,
                    ProgramAction::Write("/tmp/data".into()),
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/tmp/data".into()),
                ],
                &["InaccessiblePaths=-/dev -/etc -/opt -/usr -/var"],
            ),
            (
                vec![
                    ProgramAction::CommandStart,
                    ProgramAction::Read("/tmp/dir/file".into()),
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/tmp/dir".into()),
                    ProgramAction::Create("/tmp/dir/file".into()),
                ],
                &["InaccessiblePaths=-/dev -/etc -/opt -/usr -/var"],
            ),
            (
                vec![
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/tmp/dir/file".into()),
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/tmp/dir".into()),
                ],
                &["InaccessiblePaths=-/dev -/etc -/opt -/usr -/var"],
            ),
            (
                vec![
                    ProgramAction::CommandStart,
                    ProgramAction::Write("/var/lib/app/data".into()),
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/var/lib/app/data".into()),
                ],
                &app_dir,
            ),
            (
                vec![
                    ProgramAction::CommandStart,
                    ProgramAction::Read("/var/lib/app/data".into()),
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/var/lib/app/data".into()),
                ],
                &app_dir,
            ),
            (
                vec![
                    ProgramAction::CommandStart,
                    ProgramAction::Read("/tmp/data".into()),
                    ProgramAction::CommandStart,
                    ProgramAction::Read("/tmp/data".into()),
                    ProgramAction::Create("/tmp/data".into()),
                ],
                &[
                    "InaccessiblePaths=-/dev -/etc -/opt -/usr -/var",
                    "TemporaryFileSystem=/tmp",
                    "BindReadOnlyPaths=-/tmp/data",
                    "PrivateMounts=true",
                ],
            ),
        ] {
            assert_eq!(
                resolve_merged_paths(&["InaccessiblePaths"], &actions),
                expected
            );
        }
    }

    #[test]
    fn resolve_read_only_paths_entry_holding_exception_created() {
        let _ = simple_logger::SimpleLogger::new().init();

        for (actions, writable) in [
            // An entry another command writes exists at service start only if its creating command accessed it before
            (
                vec![
                    ProgramAction::CommandStart,
                    ProgramAction::Write("/tmp/data".into()),
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/tmp/data".into()),
                ],
                "/tmp",
            ),
            (
                vec![
                    ProgramAction::CommandStart,
                    ProgramAction::SetAttributes("/tmp/data".into()),
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/tmp/data".into()),
                ],
                "/tmp",
            ),
            (
                vec![
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/tmp/dir/file".into()),
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/tmp/dir".into()),
                ],
                "/tmp",
            ),
            (
                vec![
                    ProgramAction::CommandStart,
                    ProgramAction::Write("/var/lib/app/data".into()),
                    ProgramAction::CommandStart,
                    ProgramAction::Create("/var/lib/app/data".into()),
                ],
                "/var/lib/app",
            ),
            // A failing removal from a directory does not show it exists
            (
                vec![
                    ProgramAction::RemoveAbsentFrom("/tmp/dir".into()),
                    ProgramAction::Create("/tmp/dir".into()),
                ],
                "/tmp",
            ),
            (
                vec![
                    ProgramAction::Write("/tmp/data".into()),
                    ProgramAction::Create("/tmp/data".into()),
                ],
                "/tmp/data",
            ),
            (
                vec![
                    ProgramAction::CommandStart,
                    ProgramAction::Write("/tmp/data".into()),
                    ProgramAction::CommandStart,
                    ProgramAction::Read("/tmp/data".into()),
                    ProgramAction::Create("/tmp/data".into()),
                ],
                "/tmp/data",
            ),
        ] {
            assert_eq!(
                resolve_merged_paths(&["ReadOnlyPaths"], &actions),
                [
                    "ReadOnlyPaths=-/".to_owned(),
                    format!("ReadWritePaths=-{writable}"),
                    "PrivateMounts=true".to_owned()
                ]
            );
        }
    }

    #[test]
    fn resolve_no_exec_paths_entry_holding_exception_created() {
        let _ = simple_logger::SimpleLogger::new().init();

        let app = "/var/lib/app";
        let file = "/var/lib/app/t";
        let start = || ProgramAction::CommandStart;
        let create = || ProgramAction::Create(file.into());
        let exec = || ProgramAction::Exec(file.into());
        let read = || ProgramAction::Read(file.into());

        for (actions, executable) in [
            // An executed entry exists at service start only if its creating command, whichever it is, accessed it before
            (vec![create(), exec()], Some(app)),
            // A renamed directory
            (
                vec![
                    ProgramAction::Create("/var/lib/app/s".into()),
                    ProgramAction::Create("/var/lib/app/s/bin".into()),
                    ProgramAction::Create("/var/lib/app/s/bin/t".into()),
                    ProgramAction::Read("/var/lib/app/s".into()),
                    ProgramAction::Remove("/var/lib/app/s".into()),
                    ProgramAction::Create("/var/lib/app/f".into()),
                    ProgramAction::RequireNoMountWithin("/var/lib/app/s".into()),
                    ProgramAction::RequireSameMount("/var/lib/app/f".into(), "/var/lib/app".into()),
                    ProgramAction::Exec("/var/lib/app/f/bin/t".into()),
                ],
                Some(app),
            ),
            // Directories made with their existing ancestors, failing on those
            (
                vec![
                    ProgramAction::Read("/var".into()),
                    ProgramAction::Create("/var".into()),
                    ProgramAction::Read("/var/lib".into()),
                    ProgramAction::Create("/var/lib".into()),
                    ProgramAction::Create("/var/lib/app".into()),
                    create(),
                    exec(),
                ],
                Some("/var/lib"),
            ),
            (
                vec![
                    ProgramAction::Create("/usr/t".into()),
                    ProgramAction::Exec("/usr/t".into()),
                ],
                None,
            ),
            (
                vec![
                    ProgramAction::Create("/var/lib/jail".into()),
                    ProgramAction::PivotRoot("/var/lib/jail".into()),
                ],
                Some("/var/lib"),
            ),
            (vec![start(), exec(), start(), create()], Some(app)),
            (
                vec![
                    start(),
                    ProgramAction::Exec("/var/lib/app/d/t".into()),
                    start(),
                    ProgramAction::Create("/var/lib/app/d".into()),
                    ProgramAction::Create("/var/lib/app/d/t".into()),
                ],
                Some(app),
            ),
            (vec![start(), create(), start(), exec()], Some(app)),
            // A failing removal from a directory does not show it exists
            (
                vec![
                    ProgramAction::RemoveAbsentFrom("/var/lib/app/d".into()),
                    ProgramAction::Create("/var/lib/app/d".into()),
                    ProgramAction::Create("/var/lib/app/d/t".into()),
                    ProgramAction::Exec("/var/lib/app/d/t".into()),
                ],
                Some(app),
            ),
            (vec![read(), create(), exec()], Some(file)),
            (vec![exec(), create()], Some(file)),
            (vec![start(), exec(), start(), read(), create()], Some(file)),
            (
                vec![exec(), ProgramAction::Create("/var/lib/app/u".into())],
                Some(file),
            ),
        ] {
            let expected = executable.map_or_else(Vec::new, |executable| {
                vec![
                    "NoExecPaths=-/".to_owned(),
                    format!("ExecPaths=-{executable}"),
                    "PrivateMounts=true".to_owned(),
                ]
            });
            assert_eq!(resolve_merged_paths(&["NoExecPaths"], &actions), expected);
        }
    }

    #[test]
    fn resolve_ip_address_deny_bind() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_strict(&["IPAddressDeny"]);

        let port_80 = LocalPort::Fixed(NonZeroU16::new(80).unwrap());
        for (af, address, port, expected) in [
            (SocketFamily::Ipv4, "0.0.0.0", port_80.clone(), None),
            (SocketFamily::Ipv6, "::", port_80, None),
            (
                SocketFamily::Ipv4,
                "0.0.0.0",
                LocalPort::KernelPicked,
                Some("IPAddressDeny=any"),
            ),
            (
                SocketFamily::Ipv4,
                "127.0.0.1",
                LocalPort::KernelPicked,
                Some("IPAddressDeny=any"),
            ),
        ] {
            let actions = vec![ProgramAction::NetworkActivity(
                NetworkActivity {
                    af,
                    socket_type: SocketType::Stream,
                    kind: NetworkActivityKind::Bind,
                    local_port: Some(port),
                    address: ActivityAddress::Ip(address.parse::<IpAddr>().unwrap()),
                }
                .into(),
            )];
            let candidates: Vec<_> = resolve(&opts, &actions, Path::new("/"), &hardening_opts)
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(candidates, expected.as_slice());
        }
    }

    #[test]
    fn resolve_socket_bind_deny_port_exceptions() {
        let _ = simple_logger::SimpleLogger::new().init();

        let other_rules =
            "SocketBindDeny=ipv4:udp\nSocketBindDeny=ipv6:tcp\nSocketBindDeny=ipv6:udp";
        // Rules the port exception of network firewalling adds
        for (port, firewalling_rules) in [
            (LocalPort::KernelPicked, vec![]),
            (
                LocalPort::Fixed(NonZeroU16::new(1234).unwrap()),
                vec!["SocketBindDeny=ipv4:tcp", "SocketBindAllow=ipv4:tcp:1234"],
            ),
        ] {
            let actions = vec![ProgramAction::NetworkActivity(
                NetworkActivity {
                    af: SocketFamily::Ipv4,
                    socket_type: SocketType::Stream,
                    kind: NetworkActivityKind::Bind,
                    local_port: Some(port),
                    address: ActivityAddress::Ip("127.0.0.1".parse::<IpAddr>().unwrap()),
                }
                .into(),
            )];
            for ((opts, hardening_opts), expected) in [
                (
                    test_options_standard(&["SocketBindDeny"]),
                    vec![other_rules],
                ),
                (
                    test_options_strict(&["SocketBindDeny"]),
                    [vec![other_rules], firewalling_rules].concat(),
                ),
            ] {
                let candidates: Vec<_> = resolve(&opts, &actions, Path::new("/"), &hardening_opts)
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                assert_eq!(candidates, expected);
            }
        }
    }

    #[test]
    fn resolve_socket_bind_deny_every_rule_excepted() {
        let _ = simple_logger::SimpleLogger::new().init();

        // Binds on a fixed port in every family and protocol, like a dual-stack DNS server
        let (opts, hardening_opts) = test_options_strict(&["SocketBindDeny"]);
        let actions: Vec<_> = [
            (SocketFamily::Ipv4, "127.0.0.1"),
            (SocketFamily::Ipv6, "::1"),
        ]
        .into_iter()
        .flat_map(|(af, address)| {
            [SocketType::Stream, SocketType::Datagram].map(|socket_type| {
                ProgramAction::NetworkActivity(
                    NetworkActivity {
                        af: af.clone(),
                        socket_type,
                        kind: NetworkActivityKind::Bind,
                        local_port: Some(LocalPort::Fixed(NonZeroU16::new(53).unwrap())),
                        address: ActivityAddress::Ip(address.parse().unwrap()),
                    }
                    .into(),
                )
            })
        })
        .collect();
        assert_eq!(
            resolve_strings(&opts, &actions, Path::new("/"), &hardening_opts),
            [
                "SocketBindDeny=ipv4:tcp",
                "SocketBindAllow=ipv4:tcp:53",
                "SocketBindDeny=ipv4:udp",
                "SocketBindAllow=ipv4:udp:53",
                "SocketBindDeny=ipv6:tcp",
                "SocketBindAllow=ipv6:tcp:53",
                "SocketBindDeny=ipv6:udp",
                "SocketBindAllow=ipv6:udp:53",
            ]
        );
    }

    #[test]
    fn resolve_ip_address_deny_no_ip_address() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_strict(&["IPAddressDeny"]);

        for (kind, address, expected) in [
            (
                NetworkActivityKind::Connect,
                ActivityAddress::None,
                vec!["IPAddressDeny=any"],
            ),
            (
                NetworkActivityKind::SendRecv,
                ActivityAddress::Unknown,
                vec![],
            ),
        ] {
            let actions = vec![ProgramAction::NetworkActivity(
                NetworkActivity {
                    af: SocketFamily::Ipv4,
                    socket_type: SocketType::Datagram,
                    kind,
                    local_port: None,
                    address,
                }
                .into(),
            )];
            let candidates: Vec<_> = resolve(&opts, &actions, Path::new("/"), &hardening_opts)
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(candidates, expected);
        }
    }

    #[test]
    fn resolve_protect_kernel_tunables_mtrr() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["ProtectKernelTunables"]);

        let actions = vec![ProgramAction::Write("/proc/mtrr".into())];
        let candidates = resolve(&opts, &actions, Path::new("/"), &hardening_opts);
        assert!(candidates.is_empty());
    }

    #[test]
    fn resolve_capability_bounding_set_ptrace() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["CapabilityBoundingSet"]);

        for action in [
            ProgramAction::Syscalls(["ptrace".into()].into()),
            ProgramAction::Syscalls(["migrate_pages".into()].into()),
            ProgramAction::Syscalls(["move_pages".into()].into()),
            ProgramAction::InspectTracedProcess,
            ProgramAction::InspectUntracedProcess,
            ProgramAction::AdviseOnOtherProcessMemory,
        ] {
            let candidates = resolve(&opts, &[action], Path::new("/"), &hardening_opts);
            assert_eq!(candidates.len(), 1);
            assert!(!candidates[0].to_string().contains("CAP_SYS_PTRACE"));
        }
    }

    #[test]
    fn resolve_capability_bounding_set_nice() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["CapabilityBoundingSet"]);

        for action in [
            ProgramAction::Syscalls(["setpriority".into()].into()),
            ProgramAction::AdviseOnOtherProcessMemory,
        ] {
            let candidates = resolve(&opts, &[action], Path::new("/"), &hardening_opts);
            assert_eq!(candidates.len(), 1);
            assert!(!candidates[0].to_string().contains("CAP_SYS_NICE"));
        }
    }

    #[test]
    fn resolve_capability_bounding_set_nice_kernel_version() {
        let _ = simple_logger::SimpleLogger::new().init();

        let actions = [ProgramAction::Syscalls(["process_madvise".into()].into())];
        assert!(!drops_cap(
            &KernelVersion::new(6, 11, 0),
            &actions,
            "CAP_SYS_NICE"
        ));
        assert!(drops_cap(
            &KernelVersion::new(6, 12, 0),
            &actions,
            "CAP_SYS_NICE"
        ));
    }

    #[test]
    fn resolve_capability_bounding_set_perfmon() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (before, from) = (KernelVersion::new(6, 14, 0), KernelVersion::new(6, 15, 0));
        for action in [
            ProgramAction::AdviseOnOtherProcessMemory,
            ProgramAction::InspectTracedProcess,
            ProgramAction::InspectUntracedProcess,
        ] {
            let actions = [action];
            assert!(drops_cap(&before, &actions, "CAP_PERFMON"));
            assert!(!drops_cap(&from, &actions, "CAP_PERFMON"));
        }
        for syscall in ["perf_event_open", "bpf"] {
            let actions = [ProgramAction::Syscalls([syscall.into()].into())];
            for kernel_version in [&before, &from] {
                assert!(!drops_cap(kernel_version, &actions, "CAP_PERFMON"));
            }
        }
    }

    #[test]
    fn resolve_capability_bounding_set_kill() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["CapabilityBoundingSet"]);

        for (action, drops_cap_kill) in [
            (ProgramAction::Syscalls(["ioctl".into()].into()), true),
            (ProgramAction::AcceptKeyboardSignal, false),
            (
                ProgramAction::Syscalls(["perf_event_open".into()].into()),
                false,
            ),
        ] {
            let candidates = resolve(&opts, &[action], Path::new("/"), &hardening_opts);
            assert_eq!(candidates.len(), 1);
            assert_eq!(
                candidates[0].to_string().contains("CAP_KILL"),
                drops_cap_kill
            );
        }
    }

    #[test]
    fn resolve_capability_bounding_set_tty_config() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["CapabilityBoundingSet"]);

        for (action, drops_cap_sys_tty_config) in [
            (ProgramAction::Syscalls(["ioctl".into()].into()), true),
            (ProgramAction::ControlVirtualConsole, false),
            (ProgramAction::AcceptKeyboardSignal, false),
            (ProgramAction::Syscalls(["vhangup".into()].into()), false),
        ] {
            let candidates = resolve(&opts, &[action], Path::new("/"), &hardening_opts);
            assert_eq!(candidates.len(), 1);
            assert_eq!(
                candidates[0].to_string().contains("CAP_SYS_TTY_CONFIG"),
                drops_cap_sys_tty_config
            );
        }
    }

    #[test]
    fn resolve_capability_bounding_set_wake_lock() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["CapabilityBoundingSet"]);

        let path = "/sys/power/wake_lock";
        for (action, drops_cap_block_suspend) in [
            (ProgramAction::Write(path.into()), false),
            (ProgramAction::Write("/sys/power/wake_unlock".into()), false),
            (ProgramAction::SetAttributes(path.into()), true),
            // A walk staying on one mount, and a creation failing on the existing file
            (
                ProgramAction::RequireSameMount("/sys/power".into(), path.into()),
                true,
            ),
            (ProgramAction::Create(path.into()), true),
        ] {
            let candidates = resolve(&opts, &[action], Path::new("/"), &hardening_opts);
            assert_eq!(candidates.len(), 1);
            assert_eq!(
                candidates[0].to_string().contains("CAP_BLOCK_SUSPEND"),
                drops_cap_block_suspend
            );
        }
    }

    #[test]
    fn resolve_capability_bounding_set_syslog() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["CapabilityBoundingSet"]);

        for (action, drops_cap_syslog) in [
            (ProgramAction::Read("/dev/kmsg".into()), false),
            (ProgramAction::WriteSpecial("/dev/kmsg".into()), true),
        ] {
            let candidates = resolve(&opts, &[action], Path::new("/"), &hardening_opts);
            assert_eq!(candidates.len(), 1);
            assert_eq!(
                candidates[0].to_string().contains("CAP_SYSLOG"),
                drops_cap_syslog
            );
        }
    }

    #[test]
    fn resolve_capability_bounding_set_requested_capabilities() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["CapabilityBoundingSet"]);
        let dropped_caps = |actions: &[ProgramAction]| -> Vec<capctl::Cap> {
            let candidates = resolve(&opts, actions, Path::new("/"), &hardening_opts);
            assert_eq!(candidates.len(), 1);
            candidates[0]
                .to_string()
                .strip_prefix("CapabilityBoundingSet=~")
                .unwrap()
                .split(' ')
                .map(|cap| cap.parse().unwrap())
                .collect()
        };
        let all_caps = dropped_caps(&[]);
        assert_eq!(all_caps.len(), 18);
        for cap in &all_caps {
            let mut expected = all_caps.clone();
            expected.retain(|c| c != cap);
            assert_eq!(
                dropped_caps(&[ProgramAction::RequestCapability(*cap)]),
                expected
            );
        }
        assert_eq!(
            dropped_caps(&[ProgramAction::RequestCapability(capctl::Cap::NET_ADMIN)]),
            all_caps
        );
    }

    #[test]
    fn resolve_requested_capabilities() {
        let _ = simple_logger::SimpleLogger::new().init();

        let names = [
            "PrivateDevices",
            "ProtectKernelModules",
            "ProtectKernelLogs",
            "ProtectClock",
        ];
        let hardening_opts = HardeningOptions {
            systemd_options: Some(names.map(str::to_owned).to_vec()),
            ..HardeningOptions::standard()
        };
        for (instance_kind, privileges) in [
            (systemd::InstanceKind::System, ProcessPrivileges::ROOT),
            // In a user instance, whose `no_new_privs` adds no denial of execs granting privileges
            (
                systemd::InstanceKind::User,
                ProcessPrivileges {
                    root: false,
                    no_new_privs: true,
                },
            ),
        ] {
            let opts = build_test_options(257, &instance_kind, &privileges, &hardening_opts);
            let resolved_names = |actions: &[ProgramAction]| -> Vec<&str> {
                resolve(&opts, actions, Path::new("/"), &hardening_opts)
                    .iter()
                    .map(|opt| opt.name)
                    .collect()
            };
            assert_eq!(resolved_names(&[]), names);
            assert_eq!(
                resolved_names(&[ProgramAction::RequestCapability(capctl::Cap::NET_ADMIN)]),
                names
            );
            for (cap, dropped) in [
                (capctl::Cap::MKNOD, "PrivateDevices"),
                (capctl::Cap::SYS_RAWIO, "PrivateDevices"),
                (capctl::Cap::SYS_MODULE, "ProtectKernelModules"),
                (capctl::Cap::SYSLOG, "ProtectKernelLogs"),
                (capctl::Cap::SYS_TIME, "ProtectClock"),
                (capctl::Cap::WAKE_ALARM, "ProtectClock"),
            ] {
                let mut expected = names.to_vec();
                expected.retain(|n| *n != dropped);
                assert_eq!(
                    resolved_names(&[ProgramAction::RequestCapability(cap)]),
                    expected
                );
            }
        }
    }

    #[test]
    fn resolve_restrict_address_families_nfc_mctp() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["RestrictAddressFamilies"]);

        for (af, socket_type) in [("AF_MCTP", "SOCK_DGRAM"), ("AF_NFC", "SOCK_SEQPACKET")] {
            let actions = vec![ProgramAction::NetworkActivity(
                NetworkActivity {
                    af: SocketFamily::Other(af.into()),
                    socket_type: socket_type.parse().unwrap(),
                    kind: NetworkActivityKind::SocketCreation,
                    local_port: None,
                    address: ActivityAddress::None,
                }
                .into(),
            )];
            let candidates = resolve(&opts, &actions, Path::new("/"), &hardening_opts);
            assert_eq!(candidates.len(), 1);
            assert_eq!(
                candidates[0].to_string(),
                format!("RestrictAddressFamilies={af}")
            );
        }
    }

    #[test]
    fn resolve_exec_granting_privileges() {
        /// Options making systemd set `no_new_privs` for a service lacking `CAP_SYS_ADMIN` up to systemd 254
        const SECCOMP_OPTIONS: [&str; 11] = [
            "PrivateDevices",
            "ProtectKernelTunables",
            "ProtectKernelModules",
            "ProtectKernelLogs",
            "LockPersonality",
            "RestrictRealtime",
            "ProtectClock",
            "MemoryDenyWriteExecute",
            "SystemCallArchitectures",
            "RestrictAddressFamilies",
            "SystemCallFilter",
        ];
        /// No privileges
        const UNPRIVILEGED: ProcessPrivileges = ProcessPrivileges {
            root: false,
            no_new_privs: false,
        };
        let _ = simple_logger::SimpleLogger::new().init();

        let hardening_opts = HardeningOptions {
            systemd_options: Some(SECCOMP_OPTIONS.map(ToOwned::to_owned).to_vec()),
            ..HardeningOptions::standard()
        };
        let system = systemd::InstanceKind::System;
        let resolve_in = |major, privileges, actions: &[ProgramAction]| {
            let opts = build_test_options(major, &system, &privileges, &hardening_opts);
            resolve(&opts, actions, Path::new("/"), &hardening_opts)
        };
        let exec = [ProgramAction::ExecGrantingPrivileges(
            "/usr/bin/passwd".into(),
        )];
        let today = resolve_in(257, ProcessPrivileges::ROOT, &[]);
        assert_eq!(today.len(), SECCOMP_OPTIONS.len());

        // Only the filter classes holding a syscall systemd needs to apply the filter without the flag
        let privilege_classes = ["@privileged:EPERM", "@process:EPERM"];
        let mut expected = today.clone();
        let filter = expected
            .iter_mut()
            .find(|opt| opt.name == "SystemCallFilter")
            .unwrap();
        if let OptionValue::List(list) = &mut filter.value {
            list.values
                .retain(|class| !privilege_classes.contains(&class.as_str()));
        }
        assert_ne!(expected, today);
        for major in [255, 257] {
            assert_eq!(resolve_in(major, UNPRIVILEGED, &exec), expected);
        }

        // Any seccomp filter before systemd 255
        assert!(resolve_in(254, UNPRIVILEGED, &exec).is_empty());

        // No flag set by systemd, or already set
        for privileges in [
            ProcessPrivileges::ROOT,
            ProcessPrivileges {
                no_new_privs: true,
                ..UNPRIVILEGED
            },
        ] {
            assert_eq!(resolve_in(257, privileges, &exec), today);
        }

        // Without the action, every context gives the same options
        for major in [254, 257] {
            assert_eq!(
                resolve_in(major, UNPRIVILEGED, &[]),
                resolve_in(major, ProcessPrivileges::ROOT, &[])
            );
        }
    }

    #[test]
    fn resolve_ring_creation_denial() {
        let _ = simple_logger::SimpleLogger::new().init();

        let resolve_in = |mode, actions: &[ProgramAction]| {
            let hardening_opts = HardeningOptions {
                mode,
                systemd_options: Some(vec!["SystemCallFilter".to_owned()]),
                ..HardeningOptions::standard()
            };
            let opts = build_test_options(
                257,
                &systemd::InstanceKind::System,
                &ProcessPrivileges::ROOT,
                &hardening_opts,
            );
            resolve_strings(&opts, actions, Path::new("/"), &hardening_opts)
        };
        assert_eq!(
            resolve_in(HardeningMode::Generic, &[]),
            ["SystemCallFilter=~io_uring_setup:EPERM"]
        );

        // Denied apart from the syscall classes
        let standard = resolve_in(HardeningMode::Standard, &[]);
        assert_eq!(standard.len(), 1);
        assert!(standard[0].starts_with("SystemCallFilter=~@aio:EPERM "));
        assert!(standard[0].ends_with(" io_uring_setup:EPERM"));
        let aio = [ProgramAction::Syscalls(["io_setup".into()].into())];
        assert_eq!(
            resolve_in(HardeningMode::Standard, &aio),
            [standard[0].replace("@aio:EPERM ", "")]
        );
    }

    #[test]
    fn resolve_exec_granting_privileges_user_instance() {
        let _ = simple_logger::SimpleLogger::new().init();

        let resolve_in =
            |instance, privileges, hardening_opts: &HardeningOptions, actions: &[ProgramAction]| {
                let opts = build_test_options(257, &instance, &privileges, hardening_opts);
                resolve(&opts, actions, Path::new("/"), hardening_opts)
            };
        let system = || systemd::InstanceKind::System;
        let user = || systemd::InstanceKind::User;
        let root = || ProcessPrivileges::ROOT;
        let non_root = |no_new_privs| ProcessPrivileges {
            root: false,
            no_new_privs,
        };
        let strict = HardeningOptions::strict();
        let exec = [ProgramAction::ExecGrantingPrivileges(
            "/usr/bin/passwd".into(),
        )];

        // No option, whatever the privileges of the process
        for privileges in [root(), non_root(false)] {
            assert_eq!(resolve_in(user(), privileges, &strict, &exec), []);
        }

        // Flag already set
        assert_eq!(
            resolve_in(user(), non_root(true), &strict, &exec),
            resolve_in(user(), non_root(true), &strict, &[])
        );

        // No flag or user namespace in the system instance
        assert_eq!(
            resolve_in(system(), root(), &strict, &exec),
            resolve_in(system(), root(), &strict, &[])
        );

        // Path options updated for other actions
        for (name, action) in [
            (
                "ReadOnlyPaths",
                ProgramAction::Write("/var/lib/data".into()),
            ),
            (
                "InaccessiblePaths",
                ProgramAction::Write("/var/lib/data".into()),
            ),
            ("NoExecPaths", ProgramAction::Exec("/usr/bin/true".into())),
        ] {
            let hardening_opts = HardeningOptions {
                systemd_options: Some(vec![name.to_owned()]),
                ..HardeningOptions::strict()
            };
            let actions = [action];
            assert_eq!(
                resolve_in(user(), root(), &hardening_opts, &actions),
                resolve_in(system(), root(), &hardening_opts, &actions)
            );
        }
    }

    #[test]
    fn resolve_access_outside_user_namespace() {
        let _ = simple_logger::SimpleLogger::new().init();

        let strict = HardeningOptions::strict();
        let resolve_in = |instance, privileges, actions: &[ProgramAction]| {
            let opts = build_test_options(257, &instance, &privileges, &strict);
            resolve(&opts, actions, Path::new("/"), &strict)
        };
        let without_namespace = [
            "LockPersonality",
            "RestrictRealtime",
            "MemoryDenyWriteExecute",
            "SystemCallArchitectures",
            "RestrictAddressFamilies",
            "SystemCallFilter",
        ];
        for (action, without_nnp) in [
            (ProgramAction::JoinUserNamespace, [].as_slice()),
            (ProgramAction::InspectUntracedProcess, &without_namespace),
        ] {
            let actions = [action];

            // No user namespace in the system instance, where the capability bounding set covers access checks
            let system_options = |actions: &[ProgramAction]| {
                let mut opts = resolve_in(
                    systemd::InstanceKind::System,
                    ProcessPrivileges::ROOT,
                    actions,
                );
                opts.retain(|opt| opt.name != "CapabilityBoundingSet");
                opts
            };
            assert_eq!(system_options(&actions), system_options(&[]));

            // Only the options a user manager applies without the user namespace, and none for a join without
            // `no_new_privs`
            for (no_new_privs, expected) in [(false, without_nnp), (true, &without_namespace)] {
                let privileges = ProcessPrivileges {
                    root: false,
                    no_new_privs,
                };
                let names: Vec<_> = resolve_in(systemd::InstanceKind::User, privileges, &actions)
                    .iter()
                    .map(|opt| opt.name)
                    .collect();
                assert_eq!(names, expected);
            }
        }
    }

    #[test]
    fn resolve_traced_process_inspection_user_instance() {
        let _ = simple_logger::SimpleLogger::new().init();

        // The processes of the trace share the user namespace of the unit
        let strict = HardeningOptions::strict();
        let privileges = ProcessPrivileges {
            root: false,
            no_new_privs: false,
        };
        let opts = build_test_options(257, &systemd::InstanceKind::User, &privileges, &strict);
        assert_eq!(
            resolve(
                &opts,
                &[ProgramAction::InspectTracedProcess],
                Path::new("/"),
                &strict
            ),
            resolve(&opts, &[], Path::new("/"), &strict)
        );
    }

    #[test]
    fn resolve_private_users_user_instance_before_254() {
        let _ = simple_logger::SimpleLogger::new().init();

        let private_users_lines =
            |major, instance, hardening_opts: &HardeningOptions, actions: &[ProgramAction]| {
                let opts =
                    build_test_options(major, &instance, &ProcessPrivileges::ROOT, hardening_opts);
                resolve_strings(&opts, actions, Path::new("/"), hardening_opts)
                    .iter()
                    .filter(|opt| *opt == "PrivateUsers=true")
                    .count()
            };
        let user = || systemd::InstanceKind::User;
        let only = |name: &str| HardeningOptions {
            systemd_options: Some(vec![name.to_owned()]),
            ..HardeningOptions::strict()
        };
        let strict = HardeningOptions::strict();

        // Once for all the options a user manager enforces in a user namespace
        for major in [252, 253] {
            assert_eq!(private_users_lines(major, user(), &strict, &[]), 1);
        }
        // With each of them, as generated or once updated for an action
        let actions = [
            ProgramAction::Write("/var/lib/data".into()),
            ProgramAction::Exec("/usr/bin/true".into()),
        ];
        for (name, actions) in iproduct!(USER_NAMESPACE_OPTIONS, [&[][..], &actions]) {
            assert_eq!(
                (name, private_users_lines(252, user(), &only(name), actions)),
                (name, 1)
            );
        }

        // A user manager sets up the user namespace by itself from v254, and the system manager needs none
        assert_eq!(private_users_lines(254, user(), &strict, &[]), 0);
        assert_eq!(
            private_users_lines(252, systemd::InstanceKind::System, &strict, &[]),
            0
        );
        // No option enforced in a user namespace is left
        assert_eq!(
            private_users_lines(252, user(), &strict, &[ProgramAction::JoinUserNamespace]),
            0
        );
        for name in ["LockPersonality", "SystemCallFilter"] {
            assert_eq!(
                (name, private_users_lines(252, user(), &only(name), &[])),
                (name, 0)
            );
        }
    }

    #[test]
    fn build_options_system_instance_only() {
        let _ = simple_logger::SimpleLogger::new().init();

        let names = ["SocketBindDeny", "IPAddressDeny", "CapabilityBoundingSet"];
        let hardening_opts = HardeningOptions {
            systemd_options: Some(names.map(ToOwned::to_owned).to_vec()),
            ..HardeningOptions::strict()
        };
        let names_in = |instance| {
            build_test_options(257, &instance, &ProcessPrivileges::ROOT, &hardening_opts)
                .iter()
                .map(|opt| opt.name)
                .collect::<Vec<_>>()
        };
        assert_eq!(names_in(systemd::InstanceKind::System), names);
        assert!(names_in(systemd::InstanceKind::User).is_empty());
    }

    #[test]
    fn build_options_unprivileged_user_namespaces() {
        let _ = simple_logger::SimpleLogger::new().init();

        let hardening_opts = HardeningOptions {
            systemd_options: Some(
                USER_NAMESPACE_OPTIONS
                    .iter()
                    .map(|n| (*n).to_owned())
                    .collect(),
            ),
            ..HardeningOptions::strict()
        };
        let names_in = |instance_kind, sysctl_state| {
            build_options(&OptionContext {
                systemd_version: &SystemdVersion::new(257, 0),
                kernel_version: &KernelVersion::new(6, 4, 0),
                sysctl_state: &sysctl_state,
                instance_kind: &instance_kind,
                privileges: &ProcessPrivileges::ROOT,
                root: tempfile::tempdir().unwrap().path(),
                hardening_opts: &hardening_opts,
                unsandboxed_commands: false,
            })
            .iter()
            .map(|opt| opt.name)
            .collect::<Vec<_>>()
        };
        assert_eq!(
            names_in(systemd::InstanceKind::System, sysctl::State::none()),
            USER_NAMESPACE_OPTIONS
        );
        assert_eq!(
            names_in(systemd::InstanceKind::User, sysctl::State::all()),
            USER_NAMESPACE_OPTIONS
        );
        for sysctl_state in [
            sysctl::State::none(),
            // Each knob alone makes user namespaces unavailable
            sysctl::State {
                kernel_unprivileged_userns_clone: false,
                ..sysctl::State::all()
            },
            sysctl::State {
                user_max_user_namespaces: 0,
                ..sysctl::State::all()
            },
            sysctl::State {
                kernel_apparmor_restrict_unprivileged_userns: true,
                ..sysctl::State::all()
            },
        ] {
            assert!(names_in(systemd::InstanceKind::User, sysctl_state).is_empty());
        }
    }

    #[test]
    fn resolve_capability_bounding_set_raw_unlisted_family() {
        let _ = simple_logger::SimpleLogger::new().init();

        let (opts, hardening_opts) = test_options_standard(&["CapabilityBoundingSet"]);

        let actions = vec![ProgramAction::NetworkActivity(
            NetworkActivity {
                af: SocketFamily::Other("AF_UNLISTED".into()),
                socket_type: SocketType::Other("SOCK_RAW".into()),
                kind: NetworkActivityKind::SocketCreation,
                local_port: None,
                address: ActivityAddress::None,
            }
            .into(),
        )];
        let candidates = resolve(&opts, &actions, Path::new("/"), &hardening_opts);
        assert_eq!(candidates.len(), 1);
        assert!(!candidates[0].to_string().contains("CAP_NET_RAW"));
    }

    #[test]
    fn generated_option_lines() {
        let build = |major, instance| {
            build_test_options(
                major,
                &instance,
                &ProcessPrivileges::ROOT,
                &HardeningOptions::strict(),
            )
        };
        let system_opts = build(262, systemd::InstanceKind::System);
        let user_opts = build(262, systemd::InstanceKind::User);
        let outcome = |line| {
            (
                line,
                first_unrecognized_option_line(line, &system_opts).is_none(),
                first_unrecognized_option_line(line, &user_opts).is_none(),
            )
        };
        for line in [
            "ProtectSystem=strict",
            "ProtectHome=tmpfs",
            "PrivateTmp=disconnected",
            "PrivateMounts=true",
            "InaccessiblePaths=-/opt -/var",
            "InaccessiblePaths=-/srv",
            "ReadWritePaths=-/var/lib/a \"-/var/a b\" \"-/var/c\\:d\" -/var/g%%h",
            "TemporaryFileSystem=/var:ro",
            "TemporaryFileSystem=/var /opt",
            "TemporaryFileSystem=\"/a b:ro\"",
            "BindPaths=-/var/lib",
            "RestrictAddressFamilies=none",
            "RestrictAddressFamilies=AF_INET AF_UNIX",
            "PrivateNetwork=true",
            "ReadOnlyPaths=-/",
            "NoExecPaths=-/",
            "ExecPaths=-/usr/bin/true -/usr/lib64",
            "BindReadOnlyPaths=\"-/a b/f\" -/etc/hostname",
            "SystemCallFilter=~@mount:EPERM @swap:EPERM",
        ] {
            assert_eq!(outcome(line), (line, true, true));
        }
        // Options only a system instance supports
        for line in [
            "CapabilityBoundingSet=~CAP_NET_RAW CAP_SYS_PTRACE",
            "ProtectProc=ptraceable",
            "SocketBindDeny=ipv4:tcp",
            "SocketBindAllow=ipv4:tcp:8080",
            "IPAddressDeny=any",
            "IPAddressAllow=127.0.0.1 ::1",
        ] {
            assert_eq!(outcome(line), (line, true, false));
        }
        for line in [
            "CapabilityBoundingSet=~CAP_SYS_ADMIN CAP_NET_RAW",
            "InaccessiblePaths=/srv",
            "ExecPaths=-/usr/bin/true:/usr/bin/false",
            "ProtectSystem=strict\n",
            "ProtectSystem=strict\r\nProtectHome=tmpfs",
            "ProtectSystem",
            "[Unit]",
            "# ProtectSystem=strict",
            "Environment=SHH_FORGED=1",
            " ProtectSystem=strict",
            "ProtectSystem=strict ",
            "ProtectSystem=no",
            "ProtectSystem=",
            "ProtectSystem=strict\rEnvironment=A=1",
            "ProtectSystem=strict\0Environment=A=1",
            "ProtectSystem=strict\\",
            "PrivateMounts=false",
            "PrivateUsers=true",
            "NoNewPrivileges=false",
            "ReadWritePaths=",
            "ReadWritePaths=/etc",
            "ReadWritePaths=+/etc",
            "ReadWritePaths=-etc",
            "ReadWritePaths=-/a\tb",
            "ReadWritePaths=\"-/a \rX=1\"",
            "ReadWritePaths=-/a  -/b",
            "ReadWritePaths=-/a %h",
            "ReadWritePaths=-/a%h",
            "ReadWritePaths=\"-/a\"",
            "ReadWritePaths=\"-/a b",
            "ReadWritePaths=-/a \\",
            "BindPaths=-/tmp/a:/etc/b",
            "BindPaths=/tmp/a:/etc/b",
            "BindPaths=\"-/tmp/a:/etc/b\"",
            "BindReadOnlyPaths=-/tmp/a:/etc/b:norbind",
            "TemporaryFileSystem=/etc:mode=777",
            "TemporaryFileSystem=/etc:ro,mode=777",
            "TemporaryFileSystem=\"/etc\\:mode=777\"",
            "TemporaryFileSystem=/var:ro \"/etc\\:mode=777:ro\"",
            "TemporaryFileSystem=-/etc",
            "TemporaryFileSystem=",
            "CapabilityBoundingSet=CAP_NET_RAW",
            "CapabilityBoundingSet=",
            "CapabilityBoundingSet=~",
            "CapabilityBoundingSet=~CAP_SYS_ADMIN CAP_BOGUS",
            "SystemCallFilter=@mount:EPERM",
            "SystemCallFilter=",
            "SystemCallFilter=~@mount",
            "SystemCallFilter=~@mount:EPERM  @swap:EPERM",
            "RestrictAddressFamilies=",
            "RestrictAddressFamilies=~AF_INET",
            "SocketBindDeny=",
            "SocketBindDeny=any",
            "SocketBindDeny=ipv4:tcp ipv6:tcp",
            "SocketBindAllow=any",
            "SocketBindAllow=tcp:8080",
            "SocketBindAllow=ipv4:tcp:080",
            "SocketBindAllow=ipv4:tcp:1-65535",
            "IPAddressDeny=",
            "IPAddressAllow=any",
            "IPAddressAllow=",
            "IPAddressAllow=10.0.0.0/8",
            "IPAddressAllow=127.0.0.1 any",
            "SocketBindAllow=ipv4:tcp:0",
            "IPAddressAllow=0.0.0.0",
            "IPAddressAllow=0:0:0:0:0:0:0:1",
        ] {
            assert_eq!(outcome(line), (line, false, false));
        }
        let old_user = build(252, systemd::InstanceKind::User);
        for line in ["PrivateUsers=false", "PrivateUsers=yes", "Environment=true"] {
            assert_eq!(first_unrecognized_option_line(line, &old_user), Some(line));
        }
    }

    #[test]
    fn generated_option_possible_values() {
        let strict = HardeningOptions::strict();
        for (systemd_major, instance) in iproduct!(
            [252, 257, 262],
            [systemd::InstanceKind::System, systemd::InstanceKind::User]
        ) {
            let strict_opts =
                build_test_options(systemd_major, &instance, &ProcessPrivileges::ROOT, &strict);
            for (mode, filesystem_whitelisting, network_firewalling, root) in iproduct!(
                [
                    HardeningMode::Generic,
                    HardeningMode::Standard,
                    HardeningMode::Aggressive,
                ],
                [false, true],
                [false, true],
                [false, true]
            ) {
                let hardening_opts = HardeningOptions {
                    mode,
                    network_firewalling,
                    filesystem_whitelisting,
                    ..HardeningOptions::standard()
                };
                let privileges = ProcessPrivileges {
                    root,
                    no_new_privs: false,
                };
                for opt in
                    build_test_options(systemd_major, &instance, &privileges, &hardening_opts)
                {
                    let options: Vec<_> = opt
                        .possible_values
                        .into_iter()
                        .map(|desc| OptionWithValue {
                            name: opt.name,
                            value: desc.value,
                        })
                        .collect();
                    assert_generated(&options, &strict_opts);
                }
            }
        }
    }
}
