//! Path resolution and walks

use std::{
    ffi::OsStr,
    os::unix::ffi::OsStrExt as _,
    path::{Component, Path, PathBuf},
    sync::LazyLock,
};

use itertools::Itertools as _;
use nix::libc::pid_t;
use path_clean::PathClean as _;

use crate::{
    strace::Expression,
    summarize::{ProcessDirs, ProgramState, action::ProgramAction, split_procfs_path},
};

/// Bounds of a path walk
pub(crate) struct PathWalk<'a> {
    /// Absolute starting directory and required prefix of the walked path
    pub start: &'a Path,
    /// Directory absolute symlink targets restart from, and `..` stops at
    pub root: &'a Path,
    /// Whether every entered path must be on the mount of the start directory
    pub same_mount: bool,
}

/// Get the directory a relative path is looked up from
pub(super) fn lookup_dir<'a>(relfd: Option<&'a Expression>, cwd: &'a Path) -> Option<&'a Path> {
    match relfd.and_then(Expression::metadata) {
        Some(metadata) => fd_metadata_path(metadata),
        None => Some(cwd),
    }
}

/// Get the host path of a path argument of a process
pub(super) fn resolve_path(
    path: &Path,
    relfd: Option<&Expression>,
    dirs: &ProcessDirs,
) -> Option<PathBuf> {
    let path = match path.strip_prefix("/") {
        Ok(path) => dirs.root.join(path),
        Err(_) => lookup_dir(relfd, &dirs.cwd)?.join(path),
    };
    Some(path.components().collect())
}

/// Resolve the path `caller` passed to a syscall, following its final symlink only if `follow_last`, and record the
/// actions of the walk
pub(super) fn traverse_path(
    in_path: &mut PathBuf,
    state: &ProgramState,
    caller: pid_t,
    follow_last: bool,
    actions: &mut Vec<ProgramAction>,
) {
    let dirs = state.dirs.get(caller);
    let walk = PathWalk {
        start: Path::new("/"),
        root: &dirs.root,
        same_mount: false,
    };
    traverse_path_within(in_path, &walk, Some((caller, state)), follow_last, actions);
}

/// Resolve the path within the bounds of a walk, as passed to a syscall by a traced `caller` if a process did,
/// following its final symlink only if `follow_last`, and record the actions of the walk
pub(crate) fn traverse_path_within(
    in_path: &mut PathBuf,
    walk: &PathWalk<'_>,
    caller: Option<(pid_t, &ProgramState)>,
    follow_last: bool,
    actions: &mut Vec<ProgramAction>,
) {
    /// Max number of symlinks followed in a path walk, like the kernel
    const MAX_LINK_COUNT: usize = 40;

    debug_assert!(walk.start.is_absolute() && in_path.starts_with(walk.start));
    let mut walk_actions = Vec::new();
    let mut link_count = 0;
    let mut resolved = walk.start.to_owned();
    let mut remaining = in_path.clone();
    let mut components = remaining.components();
    // The walk starts past the start directory
    for _ in walk.start.components() {
        components.next();
    }
    while let Some(component) = components.next() {
        match component {
            Component::RootDir => walk.root.clone_into(&mut resolved),
            Component::ParentDir if resolved != walk.root => {
                walk_actions.push(ProgramAction::Read(resolved.clone()));
                resolved.pop();
            }
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => continue,
            Component::Normal(name) => {
                let path = resolved.join(name);
                let follow = follow_last || !components.as_path().as_os_str().is_empty();
                // The procfs of the caller is the one below its root or the host's, whatever bounds the walk
                if let Some((caller, state)) = caller
                    && let Some(pid) = process_entry_pid(&path, &state.dirs.get(caller).root)
                {
                    walk_actions.extend(state.process_inspection(caller, Some(pid)));
                }
                // The procfs links naming the process reading them are resolved for the caller
                if follow
                    && let Some(target) = caller
                        .and_then(|(caller, state)| {
                            own_proc_link_target(&path, &state.dirs.get(caller).root, caller)
                        })
                        .or_else(|| path.read_link().ok())
                {
                    if link_count >= MAX_LINK_COUNT {
                        // A symlink loop fails the lookup
                        *in_path = in_path.clean();
                        return;
                    }
                    link_count += 1;
                    walk_actions.push(ProgramAction::Read(path.clone()));
                    // A pseudo file, ie the target of /proc/[PID]/ns/net, has no path to walk
                    if !is_pseudo_path(&target) {
                        // The target is walked in place of the symlink, from the symlink directory if relative
                        remaining = target.join(components.as_path());
                        components = remaining.components();
                        continue;
                    }
                }
                resolved = path;
            }
        }
        if walk.same_mount && resolved != walk.start {
            walk_actions.push(ProgramAction::RequireSameMount(
                walk.start.to_owned(),
                resolved.clone(),
            ));
        }
    }
    *in_path = resolved;
    actions.extend(walk_actions);
}

/// Get the target of the `self` or `thread-self` link of the procfs below a root or the host's, as read by a process
fn own_proc_link_target(path: &Path, root: &Path, pid: pid_t) -> Option<PathBuf> {
    let (_, name) = split_procfs_path(path, root)?;
    // A thread ID also names the entry of its thread group
    match name.as_os_str().as_bytes() {
        b"self" => Some(pid.to_string().into()),
        b"thread-self" => Some(format!("{pid}/task/{pid}").into()),
        _ => None,
    }
}

/// Get the process whose directory a path is an entry of, in the procfs below a root or the host's
fn process_entry_pid(path: &Path, root: &Path) -> Option<pid_t> {
    let (_, entry) = split_procfs_path(path, root)?;
    let (pid, _) = entry.iter().collect_tuple()?;
    pid.to_str()?.parse().ok()
}

/// Get the path fd metadata names, unless it names no file of the filesystem tree
pub(super) fn fd_metadata_path(metadata: &[u8]) -> Option<&Path> {
    let path = Path::new(OsStr::from_bytes(metadata));
    (path.is_absolute() && !is_pseudo_path(path)).then_some(path)
}

/// Tell whether a path is the kernel's name for a file outside the filesystem tree
pub(super) fn is_pseudo_path(path: &Path) -> bool {
    #[expect(clippy::unwrap_used)]
    static PSEUDO_PATH_REGEX_BYTES: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        regex::bytes::Regex::new(r"^(?:[a-z]+:\[[0-9a-z]+\]/?$|/memfd:)").unwrap()
    });
    PSEUDO_PATH_REGEX_BYTES.is_match(path.as_os_str().as_bytes())
}

#[cfg(test)]
mod tests {
    use std::{fs, fs::File, os::unix, process};

    use super::*;

    /// Resolve a path from `/`, as the process running the tests, alone in its trace
    fn traverse_own(in_path: &mut PathBuf, actions: &mut Vec<ProgramAction>) {
        let pid = pid_t::try_from(process::id()).unwrap();
        let mut state = ProgramState::new("/", false);
        state.thread_groups.insert(pid, pid);
        traverse_path(in_path, &state, pid, true, actions);
    }

    #[test]
    fn resolve_path_from_process_dirs() {
        let dirs = ProcessDirs {
            root: "/jail".into(),
            cwd: "/jail/home".into(),
        };
        for (path, expected) in [
            // chdir("/tmp")
            ("/tmp", "/jail/tmp"),
            // chdir("subdir")
            ("subdir", "/jail/home/subdir"),
            // A pathname shaped like a pseudo file (eg pipe:[12345]) is a relative path
            ("pipe:[12345]", "/jail/home/pipe:[12345]"),
        ] {
            assert_eq!(
                resolve_path(Path::new(path), None, &dirs),
                Some(expected.into())
            );
        }
    }

    #[test]
    fn fd_metadata_paths() {
        assert_eq!(
            fd_metadata_path(b"/srv/data:[1234]"),
            Some(Path::new("/srv/data:[1234]"))
        );
        for metadata in [
            "plop",
            "pipe:[12334]",
            "socket:[1234]/",
            "anon_inode:[eventfd]",
            "/memfd:x (deleted)",
        ] {
            assert_eq!(fd_metadata_path(metadata.as_bytes()), None);
        }
    }

    #[test]
    fn traverse_path_lib() {
        let tmp_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp_dir.path().join("usr/lib/x86_64-linux-gnu")).unwrap();
        unix::fs::symlink(tmp_dir.path().join("usr/lib"), tmp_dir.path().join("lib")).unwrap();
        File::create(
            tmp_dir
                .path()
                .join("usr/lib/x86_64-linux-gnu/libselinux.so.1"),
        )
        .unwrap();
        unix::fs::symlink(
            tmp_dir
                .path()
                .join("usr/lib/x86_64-linux-gnu/libselinux.so.1"),
            tmp_dir
                .path()
                .join("usr/lib/x86_64-linux-gnu/libselinux.so"),
        )
        .unwrap();

        let mut in_path = tmp_dir.path().join("lib/x86_64-linux-gnu/libselinux.so");
        let mut actions = Vec::new();
        traverse_own(&mut in_path, &mut actions);
        assert_eq!(
            actions,
            vec![
                ProgramAction::Read(tmp_dir.path().join("lib")),
                ProgramAction::Read(
                    tmp_dir
                        .path()
                        .join("usr/lib/x86_64-linux-gnu/libselinux.so")
                )
            ]
        );
        assert_eq!(
            in_path,
            tmp_dir
                .path()
                .join("usr/lib/x86_64-linux-gnu/libselinux.so.1")
        );
    }

    #[test]
    fn traverse_path_parent() {
        let tmp_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp_dir.path().join("a/b")).unwrap();
        fs::create_dir_all(tmp_dir.path().join("d/e")).unwrap();
        unix::fs::symlink("../../d", tmp_dir.path().join("a/b/c")).unwrap();

        let mut in_path = tmp_dir.path().join("a/b/c/e");
        let mut actions = Vec::new();
        traverse_own(&mut in_path, &mut actions);
        assert_eq!(
            actions,
            vec![
                ProgramAction::Read(tmp_dir.path().join("a/b/c")),
                ProgramAction::Read(tmp_dir.path().join("a/b")),
                ProgramAction::Read(tmp_dir.path().join("a"))
            ]
        );
        assert_eq!(in_path, tmp_dir.path().join("d/e"));
    }

    #[test]
    fn traverse_path_loop() {
        let tmp_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp_dir.path().join("a/b")).unwrap();
        // Walking the target reaches the symlink itself again
        unix::fs::symlink(
            tmp_dir.path().join("a/b/c/../.."),
            tmp_dir.path().join("a/b/c"),
        )
        .unwrap();

        let mut in_path = tmp_dir.path().join("a/b/c/e");
        let mut actions = Vec::new();
        traverse_own(&mut in_path, &mut actions);
        assert!(actions.is_empty());
        assert_eq!(in_path, tmp_dir.path().join("a/b/c/e"));
    }

    /// Create a chain of `count` symlinks in `dir`, the last one pointing to `target`, and get their paths in walk
    /// order
    fn symlink_chain(dir: &Path, count: usize, target: &Path) -> Vec<PathBuf> {
        let links: Vec<_> = (0..count).map(|i| dir.join(format!("link{i}"))).collect();
        for (i, link) in links.iter().enumerate() {
            unix::fs::symlink(links.get(i + 1).map_or(target, PathBuf::as_path), link).unwrap();
        }
        links
    }

    #[test]
    fn traverse_path_link_limit() {
        let tmp_dir = tempfile::tempdir().unwrap();
        let dir = tmp_dir.path().join("dir");
        fs::create_dir(&dir).unwrap();
        let mut links = symlink_chain(tmp_dir.path(), 20, &dir);
        links.extend(symlink_chain(&dir, 20, &dir.join("file")));

        let mut in_path = tmp_dir.path().join("link0/link0");
        let mut actions = Vec::new();
        traverse_own(&mut in_path, &mut actions);
        assert_eq!(
            actions,
            links
                .into_iter()
                .map(ProgramAction::Read)
                .collect::<Vec<_>>()
        );
        assert_eq!(in_path, dir.join("file"));
    }

    #[test]
    fn traverse_path_link_limit_exceeded() {
        let tmp_dir = tempfile::tempdir().unwrap();
        let dir = tmp_dir.path().join("dir");
        fs::create_dir(&dir).unwrap();
        symlink_chain(tmp_dir.path(), 21, &dir);
        symlink_chain(&dir, 20, &dir.join("file"));

        let mut in_path = tmp_dir.path().join("link0/link0");
        let mut actions = Vec::new();
        traverse_own(&mut in_path, &mut actions);
        assert!(actions.is_empty());
        assert_eq!(in_path, tmp_dir.path().join("link0/link0"));
    }

    #[test]
    fn traverse_path_pseudo_target() {
        let ns_path = PathBuf::from(format!("/proc/{pid}/ns/net", pid = process::id()));
        let mut in_path = PathBuf::from("/proc/self/ns/net");
        let mut actions = Vec::new();
        traverse_own(&mut in_path, &mut actions);
        assert_eq!(
            actions,
            vec![
                ProgramAction::Read("/proc/self".into()),
                ProgramAction::Read(ns_path.clone())
            ]
        );
        assert_eq!(in_path, ns_path);
    }

    #[test]
    fn traverse_path_other_process_entries() {
        // A procfs below the root, where no entry exists
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let mut state = ProgramState::new("/", false);
        // 1002 is a thread of 1000, sharing its directories
        state.dirs.add_child_proc(1000, 1002, true);
        state.dirs.get_mut(1000).root = root.to_owned();
        state.dirs.get_mut(1001).root = root.to_owned();
        state
            .thread_groups
            .extend([(1000, 1000), (1001, 1001), (1002, 1000)]);
        let untraced = Some(ProgramAction::InspectUntracedProcess);
        let traced = Some(ProgramAction::InspectTracedProcess);
        for (caller, path, expected) in [
            (1000, "proc/2000/exe", untraced.clone()),
            (1000, "proc/2000/root/etc/passwd", untraced.clone()),
            (1000, "proc/2000/fd/0", untraced.clone()),
            (1000, "proc/2000/status", untraced.clone()),
            (1000, "proc/2000/task/2001/status", untraced.clone()),
            (1000, "proc/2000", None),
            (1000, "proc/1001/environ", traced.clone()),
            (1001, "proc/1000/exe", traced.clone()),
            (1001, "proc/1002/exe", traced.clone()),
            // The caller's own thread group
            (1000, "proc/1000/exe", None),
            (1000, "proc/1002/exe", None),
            (1002, "proc/1000/exe", None),
            // Not the procfs of the root
            (1000, "srv/proc/2000/exe", None),
        ] {
            let mut in_path = root.join(path);
            let mut actions = Vec::new();
            traverse_path(&mut in_path, &state, caller, true, &mut actions);
            assert_eq!(actions, expected.as_slice());
        }
    }

    #[test]
    fn traverse_path_other_process_link() {
        // A link entry of a process outside the trace, followed outside the procfs
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        fs::create_dir_all(root.join("proc/2000")).unwrap();
        unix::fs::symlink("/data", root.join("proc/2000/root")).unwrap();
        let mut state = ProgramState::new("/", false);
        state.dirs.get_mut(1000).root = root.to_owned();
        state.thread_groups.insert(1000, 1000);
        let mut in_path = root.join("proc/2000/root/file");
        let mut actions = Vec::new();
        traverse_path(&mut in_path, &state, 1000, true, &mut actions);
        assert_eq!(
            actions,
            [
                ProgramAction::InspectUntracedProcess,
                ProgramAction::Read(root.join("proc/2000/root"))
            ]
        );
        assert_eq!(in_path, root.join("data/file"));
    }

    #[test]
    fn traverse_path_proc_self() {
        // The root's procfs links name another process than the walking one
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let proc = root.join("proc");
        fs::create_dir(&proc).unwrap();
        let mut state = ProgramState::new("/", false);
        state.dirs.get_mut(1000).root = root.to_owned();
        state.thread_groups.insert(1000, 1000);
        for (link, target, expected) in [
            ("self", "2000", "1000"),
            ("thread-self", "2000/task/2000", "1000/task/1000"),
        ] {
            unix::fs::symlink(target, proc.join(link)).unwrap();
            // The link itself, unfollowed
            let mut in_path = proc.join(link);
            let mut actions = Vec::new();
            traverse_path(&mut in_path, &state, 1000, false, &mut actions);
            assert!(actions.is_empty());
            assert_eq!(in_path, proc.join(link));
            in_path = proc.join(link).join("exe");
            traverse_path(&mut in_path, &state, 1000, true, &mut actions);
            assert_eq!(actions, [ProgramAction::Read(proc.join(link))]);
            assert_eq!(in_path, proc.join(expected).join("exe"));
        }
    }

    #[test]
    fn traverse_path_within_procfs_bound() {
        // A walk bounded by the procfs of the caller's root, like openat2 with RESOLVE_IN_ROOT on its descriptor
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let proc = root.join("proc");
        fs::create_dir(&proc).unwrap();
        unix::fs::symlink("2000", proc.join("self")).unwrap();
        let mut state = ProgramState::new("/", false);
        state.dirs.get_mut(1000).root = root.to_owned();
        state.thread_groups.insert(1000, 1000);
        let walk = PathWalk {
            start: &proc,
            root: &proc,
            same_mount: false,
        };
        for (path, expected, resolved) in [
            (
                "2000/exe",
                vec![ProgramAction::InspectUntracedProcess],
                "2000/exe",
            ),
            (
                "self/exe",
                vec![ProgramAction::Read(proc.join("self"))],
                "1000/exe",
            ),
        ] {
            let mut in_path = proc.join(path);
            let mut actions = Vec::new();
            traverse_path_within(
                &mut in_path,
                &walk,
                Some((1000, &state)),
                true,
                &mut actions,
            );
            assert_eq!(actions, expected);
            assert_eq!(in_path, proc.join(resolved));
        }
    }
}
