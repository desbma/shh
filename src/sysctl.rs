//! Sysctl handling

use std::{any::type_name, fs, io, path::PathBuf, str::FromStr};

use anyhow::Context as _;

/// State of system sysctl knobs
pub(crate) struct State {
    pub kernel_unprivileged_userns_clone: bool,
    pub kernel_apparmor_restrict_unprivileged_userns: bool,
    pub user_max_user_namespaces: u32,
    pub ipv6_bindv6only: bool,
}

impl State {
    /// Fetch current state
    pub(crate) fn fetch() -> anyhow::Result<Self> {
        Ok(Self {
            // This sysctl comes from a patch commonly applied by Linux distros, but may not be here
            // In this case the vanilla behavior is to allow unprivileged user namespaces
            kernel_unprivileged_userns_clone: Self::read_bool_or(
                "kernel/unprivileged_userns_clone",
                true,
            )?,
            // This sysctl comes from an Ubuntu kernel patch
            kernel_apparmor_restrict_unprivileged_userns: Self::read_bool_or(
                "kernel/apparmor_restrict_unprivileged_userns",
                false,
            )?,
            user_max_user_namespaces: Self::read("user/max_user_namespaces")?,
            ipv6_bindv6only: Self::read_bool("net/ipv6/bindv6only")?,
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

    fn read<T>(key: &str) -> anyhow::Result<T>
    where
        T: FromStr,
    {
        let path: PathBuf = ["/proc/sys", key].iter().collect();
        let val_str = fs::read_to_string(&path)
            .map(|s| s.trim_end().to_owned())
            .with_context(|| format!("Failed to read {path:?}"))?;
        val_str
            .parse()
            .map_err(|_| anyhow::anyhow!("Failed to parse {:?} into {}", val_str, type_name::<T>()))
    }

    fn read_bool(key: &str) -> anyhow::Result<bool> {
        Ok(Self::read::<u8>(key)? != 0)
    }

    /// Read a Boolean sysctl, returning `missing` when absent
    fn read_bool_or(key: &str, missing: bool) -> anyhow::Result<bool> {
        Self::read_bool(key).or_else(|err| {
            err.root_cause()
                .downcast_ref::<io::Error>()
                .is_some_and(|ioerr| ioerr.kind() == io::ErrorKind::NotFound)
                .then_some(missing)
                .ok_or(err)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_bool_or_error() {
        assert!(State::read_bool_or("kernel/missing", true).unwrap());
        // Neither a value of another type nor a directory counts as missing
        assert!(State::read_bool_or("kernel/ostype", true).is_err());
        assert!(State::read_bool_or("kernel", true).is_err());
    }
}
