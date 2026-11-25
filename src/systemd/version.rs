//! Systemd & kernel version

use std::{fmt, io::BufRead as _, process::Command, str};

#[derive(Debug, Ord, PartialOrd, Eq, PartialEq)]
pub(crate) struct SystemdVersion {
    pub major: u16,
    pub minor: u16,
}

impl SystemdVersion {
    pub(crate) const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    pub(crate) fn local_system() -> anyhow::Result<Self> {
        let output = Command::new("systemctl").arg("--version").output()?;
        anyhow::ensure!(
            output.status.success(),
            "systemctl invocation failed with code {:?}",
            output.status
        );
        let line = output
            .stdout
            .lines()
            .next()
            .ok_or_else(|| anyhow::anyhow!("Unable to get systemd version"))??;
        Self::parse_version_line(&line)
    }

    fn parse_version_line(s: &str) -> anyhow::Result<Self> {
        let version = s
            .split_once('(')
            .ok_or_else(|| anyhow::anyhow!("Unable to parse systemd version"))?
            .1
            .split_once(')')
            .ok_or_else(|| anyhow::anyhow!("Unable to parse systemd version"))?
            .0;
        let non_digit = |c: char| !c.is_ascii_digit();
        let (major, suffix) = version.split_at(version.find(non_digit).unwrap_or(version.len()));
        let major = major.parse()?;
        let minor = if let Some(rest) = suffix.strip_prefix('.') {
            // Actual minor version
            rest.split_once(non_digit)
                .map_or(rest, |(digits, _)| digits)
                .parse()?
        } else {
            // RC or distro suffix
            0
        };
        Ok(Self { major, minor })
    }
}

impl fmt::Display for SystemdVersion {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

#[derive(Ord, PartialOrd, Eq, PartialEq)]
pub(crate) struct KernelVersion {
    major: u16,
    minor: u16,
    release: u16,
}

impl KernelVersion {
    pub(crate) fn new(major: u16, minor: u16, release: u16) -> Self {
        Self {
            major,
            minor,
            release,
        }
    }

    pub(crate) fn local_system() -> anyhow::Result<Self> {
        let output = Command::new("uname").arg("-r").output()?;
        anyhow::ensure!(
            output.status.success(),
            "uname invocation failed with code {:?}",
            output.status
        );
        let tokens: Vec<_> = str::from_utf8(&output.stdout)?.splitn(3, '.').collect();
        let release = tokens
            .get(2)
            .ok_or_else(|| anyhow::anyhow!("Unable to get kernel release version"))?
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>();
        Ok(Self {
            major: tokens
                .first()
                .ok_or_else(|| anyhow::anyhow!("Unable to get kernel major version"))?
                .parse()?,
            minor: tokens
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("Unable to get kernel minor version"))?
                .parse()?,
            release: release.parse()?,
        })
    }
}

impl fmt::Display for KernelVersion {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.release)
    }
}

#[cfg(test)]
mod tests {
    use crate::systemd::SystemdVersion;

    #[test]
    fn parse_version() {
        assert_eq!(
            SystemdVersion::parse_version_line("systemd 254 (254.1)").unwrap(),
            SystemdVersion::new(254, 1)
        );
        assert_eq!(
            SystemdVersion::parse_version_line("systemd 255 (255~rc3-2)").unwrap(),
            SystemdVersion::new(255, 0)
        );
    }
}
