//! Reading and writing of profile data files

use std::{
    fs::{self, File},
    io::{self, BufWriter, Read as _},
    path::{Path, PathBuf},
};

use anyhow::Context as _;

use crate::{cl::HardeningOptions, summarize::ProgramAction, systemd::ProcessPrivileges};

/// Run of a service command
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct ServiceCommandRun {
    /// Whether the command runs without sandboxing
    pub unsandboxed: bool,
    /// Actions of the command, none if it was not run
    pub profile: Vec<ProgramAction>,
}

/// Profile of a service instance
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct InstanceProfile {
    pub hardening_opts: HardeningOptions,
    /// Working directory of the commands
    pub working_dir: PathBuf,
    /// Privileges of the sandboxed commands
    pub privileges: ProcessPrivileges,
    /// Runs of the commands, in execution order
    pub command_runs: Vec<ServiceCommandRun>,
}

impl InstanceProfile {
    /// Write the profile to a file
    pub(crate) fn write(&self, path: &Path) -> anyhow::Result<()> {
        let profile_data = postcard::to_stdvec(self).context("Failed to serialize profile")?;
        fs::write(path, profile_data).with_context(|| format!("Failed to write {path:?}"))
    }

    /// Read the profile from a file
    pub(crate) fn read(path: &Path) -> anyhow::Result<Self> {
        let profile_data = fs::read(path).with_context(|| format!("Failed to read {path:?}"))?;
        postcard::from_bytes(&profile_data)
            .with_context(|| format!("Failed to deserialize profile from {path:?}"))
    }
}

/// Profile data file a profiled command writes, locked until written
pub(crate) struct ProfileWriter(File);

impl ProfileWriter {
    /// Create and lock a profile data file
    pub(crate) fn create(path: &Path) -> anyhow::Result<Self> {
        let file = File::create(path).with_context(|| format!("Failed to create {path:?}"))?;
        file.lock()
            .with_context(|| format!("Failed to lock {path:?}"))?;
        Ok(Self(file))
    }

    /// Write the actions of the profiled command, then release the lock
    pub(crate) fn write(self, actions: &[ProgramAction]) -> anyhow::Result<()> {
        postcard::to_io(actions, BufWriter::new(self.0)).context("Failed to serialize profile")?;
        Ok(())
    }
}

/// Read the actions of a profile data file, waiting for its writer to release it, none if the file does not exist
pub(crate) fn read(path: &Path) -> anyhow::Result<Option<Vec<ProgramAction>>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("Failed to open {path:?}")),
    };
    file.lock_shared()
        .with_context(|| format!("Failed to lock {path:?}"))?;
    let mut profile_data = Vec::new();
    // Read through the handle holding the lock
    #[expect(clippy::verbose_file_reads)]
    file.read_to_end(&mut profile_data)
        .with_context(|| format!("Failed to read {path:?}"))?;
    postcard::from_bytes(&profile_data)
        .map(Some)
        .with_context(|| format!("Failed to deserialize profile from {path:?}"))
}

#[cfg(test)]
mod tests {
    use std::{
        thread::{self, sleep},
        time::Duration,
    };

    use super::*;

    #[test]
    fn read_waits_for_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("001");
        let actions = vec![ProgramAction::CommandStart];
        let writer = ProfileWriter::create(&path).unwrap();
        let reader = thread::spawn(move || read(&path).unwrap());
        sleep(Duration::from_millis(100));
        writer.write(&actions).unwrap();
        assert_eq!(reader.join().unwrap(), Some(actions));
    }

    #[test]
    fn instance_profile_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.service");
        let profile = InstanceProfile {
            hardening_opts: HardeningOptions::strict(),
            working_dir: "/srv".into(),
            privileges: ProcessPrivileges::ROOT,
            command_runs: vec![ServiceCommandRun {
                unsandboxed: true,
                profile: vec![ProgramAction::Read("/etc".into())],
            }],
        };
        profile.write(&path).unwrap();
        assert_eq!(InstanceProfile::read(&path).unwrap(), profile);
    }

    #[test]
    fn read_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read(&dir.path().join("001")).unwrap(), None);
    }

    #[test]
    fn read_empty_file() {
        // Left by a killed writer
        let file = tempfile::NamedTempFile::new().unwrap();
        assert!(read(file.path()).is_err());
    }

    #[test]
    fn profile_write_reports_flush_failure() {
        let writer = ProfileWriter::create(Path::new("/dev/full")).unwrap();
        assert!(writer.write(&[ProgramAction::CommandStart]).is_err());
    }
}
