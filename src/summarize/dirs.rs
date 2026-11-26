//! Root and working directories of the traced processes

use std::{collections::HashMap, path::PathBuf};

use nix::libc::pid_t;

/// Directories a process resolves paths from
#[derive(Debug, Clone)]
pub(crate) struct ProcessDirs {
    pub root: PathBuf,
    /// Working directory
    pub cwd: PathBuf,
}

/// Identifier of the directories processes share
type DirsId = usize;

/// Root and working directories of each traced process
#[derive(Debug)]
pub(crate) struct ProcessDirsTracker {
    /// Directories of the processes whose creation was not traced
    initial: ProcessDirs,
    /// Directories by identifier, the initial ones for an identifier missing here
    dirs: HashMap<DirsId, ProcessDirs>,
    /// Identifier of the directories of each known process
    pid_dirs: HashMap<pid_t, DirsId>,
    /// Counter for allocating identifiers
    next_id: DirsId,
}

impl ProcessDirsTracker {
    pub(crate) fn new(initial: ProcessDirs) -> Self {
        Self {
            initial,
            dirs: HashMap::new(),
            pid_dirs: HashMap::new(),
            next_id: 0,
        }
    }

    /// Get the directories of a process
    pub(crate) fn get(&self, pid: pid_t) -> &ProcessDirs {
        self.pid_dirs
            .get(&pid)
            .and_then(|id| self.dirs.get(id))
            .unwrap_or(&self.initial)
    }

    /// Get the directories of a process to change them
    pub(crate) fn get_mut(&mut self, pid: pid_t) -> &mut ProcessDirs {
        let id = self.id(pid);
        self.dirs.entry(id).or_insert_with(|| self.initial.clone())
    }

    /// Register a child process, and whether it shares its parent's directories
    pub(crate) fn add_child_proc(&mut self, parent_pid: pid_t, child_pid: pid_t, share: bool) {
        let id = if share {
            self.id(parent_pid)
        } else {
            self.copy(parent_pid)
        };
        self.pid_dirs.insert(child_pid, id);
    }

    /// Give a process its own copy of its directories
    pub(crate) fn split(&mut self, pid: pid_t) {
        let id = self.copy(pid);
        self.pid_dirs.insert(pid, id);
    }

    /// Get the identifier of the directories of a process, a new one if the process is unknown
    fn id(&mut self, pid: pid_t) -> DirsId {
        let next_id = &mut self.next_id;
        *self.pid_dirs.entry(pid).or_insert_with(|| {
            let id = *next_id;
            *next_id += 1;
            id
        })
    }

    /// Copy the directories of a process under a new identifier
    fn copy(&mut self, pid: pid_t) -> DirsId {
        let dirs = self.get(pid).clone();
        let id = self.next_id;
        self.next_id += 1;
        self.dirs.insert(id, dirs);
        id
    }
}
