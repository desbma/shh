//! Sysctl handling

use std::{any::type_name, fs, io, path::Path, str::FromStr};

use anyhow::Context as _;

/// State of system sysctl knobs
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
pub(crate) struct State {
    pub kernel_unprivileged_userns_clone: bool,
    pub kernel_apparmor_restrict_unprivileged_userns: bool,
    pub user_max_user_namespaces: u32,
    pub ipv6_bindv6only: bool,
}

impl State {
    /// Fetch current state
    pub(crate) fn fetch() -> anyhow::Result<Self> {
        Self::fetch_from(Path::new("/proc/sys"))
    }

    /// Fetch state from a sysctl directory
    fn fetch_from(dir: &Path) -> anyhow::Result<Self> {
        Ok(Self {
            // This sysctl comes from a patch commonly applied by Linux distros, but may not be here
            // In this case the vanilla behavior is to allow unprivileged user namespaces
            kernel_unprivileged_userns_clone: Self::read_bool_or(
                dir,
                "kernel/unprivileged_userns_clone",
                true,
            )?,
            // This sysctl comes from an Ubuntu kernel patch
            kernel_apparmor_restrict_unprivileged_userns: Self::read_bool_or(
                dir,
                "kernel/apparmor_restrict_unprivileged_userns",
                false,
            )?,
            // This sysctl is only missing where /proc/sys is hidden
            user_max_user_namespaces: Self::read_or(dir, "user/max_user_namespaces", 0)?,
            // This sysctl is missing where /proc/sys is hidden, and on kernels without IPv6
            ipv6_bindv6only: Self::read_bool_or(dir, "net/ipv6/bindv6only", false)?,
        })
    }

    /// Generate synthetic "all is supported" state
    pub(crate) fn all() -> Self {
        Self {
            kernel_unprivileged_userns_clone: true,
            kernel_apparmor_restrict_unprivileged_userns: false,
            user_max_user_namespaces: u32::MAX,
            ipv6_bindv6only: false,
        }
    }

    /// Generate synthetic "none is supported" state
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self {
            kernel_unprivileged_userns_clone: false,
            kernel_apparmor_restrict_unprivileged_userns: true,
            user_max_user_namespaces: 0,
            ipv6_bindv6only: false,
        }
    }

    /// Read a sysctl, returning `missing` when absent
    fn read_or<T>(dir: &Path, key: &str, missing: T) -> anyhow::Result<T>
    where
        T: FromStr,
    {
        let path = dir.join(key);
        let val_str = match fs::read_to_string(&path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(missing),
            res => res.with_context(|| format!("Failed to read {path:?}"))?,
        };
        let val_str = val_str.trim_end();
        val_str
            .parse()
            .map_err(|_| anyhow::anyhow!("Failed to parse {:?} into {}", val_str, type_name::<T>()))
    }

    /// Read a Boolean sysctl, returning `missing` when absent
    fn read_bool_or(dir: &Path, key: &str, missing: bool) -> anyhow::Result<bool> {
        Ok(Self::read_or::<u8>(dir, key, missing.into())? != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_from_uses_defaults_only_for_missing_keys() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            State::fetch_from(dir.path()).unwrap(),
            State {
                kernel_unprivileged_userns_clone: true,
                kernel_apparmor_restrict_unprivileged_userns: false,
                user_max_user_namespaces: 0,
                ipv6_bindv6only: false,
            }
        );
        for (key, val) in [
            ("kernel/unprivileged_userns_clone", "0\n"),
            ("kernel/apparmor_restrict_unprivileged_userns", "1\n"),
            ("user/max_user_namespaces", "62154\n"),
            ("net/ipv6/bindv6only", "1\n"),
        ] {
            let path = dir.path().join(key);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, val).unwrap();
        }
        assert_eq!(
            State::fetch_from(dir.path()).unwrap(),
            State {
                kernel_unprivileged_userns_clone: false,
                kernel_apparmor_restrict_unprivileged_userns: true,
                user_max_user_namespaces: 62154,
                ipv6_bindv6only: true,
            }
        );
    }

    #[test]
    fn fetch_from_rejects_invalid_sysctls() {
        for key in [
            "kernel/unprivileged_userns_clone",
            "kernel/apparmor_restrict_unprivileged_userns",
            "user/max_user_namespaces",
            "net/ipv6/bindv6only",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(key);
            // Neither a value of another type nor a directory counts as missing
            fs::create_dir_all(&path).unwrap();
            assert!(State::fetch_from(dir.path()).is_err());
            fs::remove_dir(&path).unwrap();
            fs::write(path, "invalid\n").unwrap();
            assert!(State::fetch_from(dir.path()).is_err());
        }
    }
}
