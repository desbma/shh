//! Profile data files, written by a profiled command and read to merge them

use std::{fs::File, io::Read as _, path::Path};

use anyhow::Context as _;

use crate::summarize::ProgramAction;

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
    pub(crate) fn write(mut self, actions: &[ProgramAction]) -> anyhow::Result<()> {
        postcard::to_io(actions, &mut self.0).context("Failed to serialize profile")?;
        Ok(())
    }
}

/// Read the actions of a profile data file, waiting for its writer to release it
pub(crate) fn read(path: &Path) -> anyhow::Result<Vec<ProgramAction>> {
    let mut file = File::open(path).with_context(|| format!("Failed to open {path:?}"))?;
    file.lock_shared()
        .with_context(|| format!("Failed to lock {path:?}"))?;
    let mut profile_data = Vec::new();
    // Read through the handle holding the lock
    #[expect(clippy::verbose_file_reads)]
    file.read_to_end(&mut profile_data)
        .with_context(|| format!("Failed to read {path:?}"))?;
    postcard::from_bytes(&profile_data)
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
        assert_eq!(reader.join().unwrap(), actions);
    }
}
