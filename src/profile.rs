//! Reading and writing of profile data files

use std::{
    fs::{self, File},
    io::{self, Read as _, Write as _},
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

/// Record of a profile data file
#[derive(serde::Serialize, serde::Deserialize)]
enum ProfileRecord {
    /// Action of the profiled command
    Action(ProgramAction),
    /// End of a complete profile
    End,
    /// End of a profile its writer gave up
    GivenUp,
}

/// Profile data file of a profiled command, locked until dropped
pub(crate) struct ProfileWriter {
    file: File,
    /// Whether the profile is marked complete
    finished: bool,
}

impl ProfileWriter {
    /// Create and lock a profile data file
    pub(crate) fn create(path: &Path) -> anyhow::Result<Self> {
        let file = File::create(path).with_context(|| format!("Failed to create {path:?}"))?;
        file.lock()
            .with_context(|| format!("Failed to lock {path:?}"))?;
        Ok(Self {
            file,
            finished: false,
        })
    }

    /// Append an action of the profiled command
    pub(crate) fn append(&mut self, action: &ProgramAction) -> anyhow::Result<()> {
        self.append_record(&ProfileRecord::Action(action.clone()))
    }

    /// Mark the profile as complete, then release the lock
    pub(crate) fn finish(mut self) -> anyhow::Result<()> {
        self.append_record(&ProfileRecord::End)?;
        self.finished = true;
        Ok(())
    }

    fn append_record(&mut self, record: &ProfileRecord) -> anyhow::Result<()> {
        let record_data =
            postcard::to_stdvec(record).context("Failed to serialize profile record")?;
        self.file
            .write_all(&record_data)
            .context("Failed to write profile record")
    }
}

impl Drop for ProfileWriter {
    fn drop(&mut self) {
        if !self.finished
            && let Err(err) = self.append_record(&ProfileRecord::GivenUp)
        {
            log::error!("Failed to mark the profile as given up: {err:#}");
        }
    }
}

/// Read a profile data file, waiting for its writer to release it, none if the file does not exist
pub(crate) fn read(
    path: &Path,
    allow_unterminated: bool,
) -> anyhow::Result<Option<Vec<ProgramAction>>> {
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
    let mut unread = profile_data.as_slice();
    let mut actions = Vec::new();
    loop {
        match postcard::take_from_bytes(unread) {
            Ok((ProfileRecord::Action(action), rest)) => {
                actions.push(action);
                unread = rest;
            }
            Ok((ProfileRecord::End, _)) => break,
            Ok((ProfileRecord::GivenUp, _)) => {
                anyhow::bail!("Profile data file {path:?} was given up by its writer")
            }
            // A killed writer leaves no mark, and may leave its last record cut short
            Err(postcard::Error::DeserializeUnexpectedEnd) => {
                anyhow::ensure!(
                    allow_unterminated,
                    "Unterminated profile data file {path:?}"
                );
                break;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("Failed to deserialize profile from {path:?}"));
            }
        }
    }
    Ok(Some(actions))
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
        let mut writer = ProfileWriter::create(&path).unwrap();
        let reader = thread::spawn(move || read(&path, false).unwrap());
        sleep(Duration::from_millis(100));
        writer.append(&ProgramAction::CommandStart).unwrap();
        writer.finish().unwrap();
        assert_eq!(
            reader.join().unwrap(),
            Some(vec![ProgramAction::CommandStart])
        );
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
        assert_eq!(read(&dir.path().join("001"), false).unwrap(), None);
    }

    #[test]
    fn read_unfinished_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("001");
        let actions = ["/a", "/b"].map(|p| ProgramAction::Read(p.into()));
        let mut writer = ProfileWriter::create(&path).unwrap();
        for action in &actions {
            writer.append(action).unwrap();
        }
        writer.finish().unwrap();
        let finished = fs::read(&path).unwrap();
        for (profile_data, expected) in [
            ([].as_slice(), [].as_slice()),
            // Without its mark, then with its last action cut short
            (&finished[..finished.len() - 1], &actions),
            (&finished[..finished.len() - 2], &actions[..1]),
        ] {
            fs::write(&path, profile_data).unwrap();
            assert_eq!(read(&path, true).unwrap(), Some(expected.to_vec()));
            assert_eq!(
                read(&path, false).unwrap_err().to_string(),
                format!("Unterminated profile data file {path:?}")
            );
        }

        // No record starts with this byte
        fs::write(&path, b"\x7f").unwrap();
        assert!(read(&path, true).is_err());
    }

    #[test]
    fn read_abandoned_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("001");
        let mut writer = ProfileWriter::create(&path).unwrap();
        writer.append(&ProgramAction::CommandStart).unwrap();
        drop(writer);
        assert_eq!(
            read(&path, true).unwrap_err().to_string(),
            format!("Profile data file {path:?} was given up by its writer")
        );
    }

    #[test]
    fn append_reports_write_failure() {
        let mut writer = ProfileWriter::create(Path::new("/dev/full")).unwrap();
        assert!(writer.append(&ProgramAction::CommandStart).is_err());
        assert!(writer.finish().is_err());
    }
}
