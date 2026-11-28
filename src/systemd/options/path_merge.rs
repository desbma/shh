//! Reduction of the path lists of options to fewer paths

use std::{
    collections::{HashMap, HashSet},
    num::NonZeroUsize,
    path::{Path, PathBuf},
};

use itertools::Itertools as _;

use super::{OptionValue, OptionWithValue, PathMount, protect_read_only_paths};
use crate::summarize::ProgramAction;

/// Limits of a merge of paths into their common ancestors
#[derive(Clone, Copy)]
struct MergeConstraints<'a> {
    /// Path count above which merging is attempted
    pub threshold: NonZeroUsize,
    /// Ancestors that paths can not be merged into
    pub forbidden: &'a HashSet<PathBuf>,
}

/// Drop the paths below other paths of a list, sorting the remaining ones
pub(super) fn drop_descendant_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut paths: Vec<_> = paths
        .iter()
        .filter(|e| !paths.iter().any(|oe| *e != oe && e.starts_with(oe)))
        .cloned()
        .collect();
    paths.sort_unstable();
    paths
}

/// Merge paths into common ancestors if more than the threshold, else drop the paths below others
fn merge_similar_paths(
    paths: &[PathBuf],
    MergeConstraints {
        threshold,
        forbidden,
    }: MergeConstraints<'_>,
) -> Vec<PathBuf> {
    if paths.len() <= threshold.get() {
        return drop_descendant_paths(paths);
    }
    let mut children: HashMap<PathBuf, HashSet<PathBuf>> = HashMap::new();
    for path in paths {
        for (child, parent) in path.ancestors().tuple_windows() {
            children
                .entry(parent.to_path_buf())
                .or_default()
                .insert(child.to_path_buf());
        }
    }
    let initial_candidates = vec![PathBuf::from("/")];
    let mut candidates = initial_candidates.clone();
    loop {
        let mut advancing = false;
        let mut new_candidates = Vec::with_capacity(candidates.len());
        let mut to_expand: Vec<&PathBuf> = candidates.iter().collect();
        while let Some(candidate) = to_expand.pop() {
            match children.get(candidate) {
                Some(candidate_children) if !paths.contains(candidate) => {
                    for child in candidate_children {
                        if forbidden.contains(child) {
                            // Replace a forbidden candidate with its children
                            to_expand.push(child);
                        } else {
                            new_candidates.push(child.to_owned());
                        }
                    }
                    advancing |= !candidate_children.is_empty();
                }
                _ => {
                    new_candidates.push(candidate.to_owned());
                }
            }
        }
        // Bail out if:
        // not progressing anymore (paths don't have children)
        if !advancing
        // previous candidate count were lower, and new one is above threshold
        || ((new_candidates.len() > threshold.get())
            && (candidates.len() < new_candidates.len())
            && (candidates != initial_candidates))
        // not less path than initial input
        || (new_candidates.len() >= paths.len())
        {
            break;
        }
        candidates = new_candidates;
    }
    if candidates == initial_candidates {
        paths.to_vec()
    } else {
        candidates.sort_unstable();
        candidates
    }
}

/// Collect the values of the path lists with a given mount
fn mount_paths(opts: &[OptionWithValue<&'static str>], mount: PathMount) -> HashSet<PathBuf> {
    opts.iter()
        .filter_map(|o| match &o.value {
            OptionValue::List(list) if list.paths == Some(mount) => Some(&list.values),
            _ => None,
        })
        .flatten()
        .map(PathBuf::from)
        .collect()
}

/// Merge similar paths in the lists with a given mount, never into a forbidden path
fn merge_mount_paths(
    opts: &mut [OptionWithValue<&'static str>],
    mount: PathMount,
    threshold: NonZeroUsize,
    forbidden: &HashSet<PathBuf>,
) {
    for option in opts {
        if let OptionValue::List(list) = &mut option.value
            && list.paths == Some(mount)
        {
            list.values = merge_similar_paths(
                list.values
                    .iter()
                    .map(PathBuf::from)
                    .collect::<Vec<_>>()
                    .as_slice(),
                MergeConstraints {
                    threshold,
                    forbidden,
                },
            )
            .into_iter()
            .filter_map(|p| p.to_str().map(ToOwned::to_owned))
            .collect();
        }
    }
}

/// Merge similar paths in the path lists of resolved options
pub(crate) fn merge_option_paths(
    opts: &mut [OptionWithValue<&'static str>],
    actions: &[ProgramAction],
    threshold: NonZeroUsize,
) {
    // Merge paths in compatible options, post option merging.
    // A path is read-only when a read-only path sits between it and its closest writable ancestor (both included),
    // so writable paths are merged first, never into the ancestors of a read-only path with a writable path below,
    // then read-only paths, never between a writable path and its closest merged writable ancestor.
    // No merge result may separate paths that need the same mount.
    // Other paths are never merged into a path `ProtectSystem=` or `ProtectHome=` can put a read-only entry on.
    // Note: this can still simplify paths to a point where that negates another option of the same mount kind, for
    // example:
    // TemporaryFileSystem=/dev:ro
    // BindReadOnlyPaths=/dev
    let split_paths: HashSet<PathBuf> = actions
        .iter()
        .filter_map(|a| match a {
            ProgramAction::RequireSameMount(path1, path2) => Some((path1, path2)),
            _ => None,
        })
        .flat_map(|(path1, path2)| {
            path1
                .ancestors()
                .chain(path2.ancestors())
                .filter(|p| path1.starts_with(p) != path2.starts_with(p))
                .map(Path::to_path_buf)
        })
        .collect();
    let ro_paths = mount_paths(opts, PathMount::ReadOnly);
    let rw_paths = mount_paths(opts, PathMount::Writable);
    let rw_forbidden = ro_paths
        .iter()
        .filter(|ro| rw_paths.iter().any(|rw| rw.starts_with(ro)))
        .flat_map(|ro| ro.ancestors().map(Path::to_path_buf))
        .chain(split_paths.iter().cloned())
        .collect();
    merge_mount_paths(opts, PathMount::Writable, threshold, &rw_forbidden);
    let merged_rw_paths = mount_paths(opts, PathMount::Writable);
    let ro_forbidden = rw_paths
        .iter()
        .flat_map(|rw| {
            rw.ancestors()
                .take_while_inclusive(|p| !merged_rw_paths.contains(*p))
                .map(Path::to_path_buf)
        })
        .chain(split_paths.iter().cloned())
        .collect();
    merge_mount_paths(opts, PathMount::ReadOnly, threshold, &ro_forbidden);
    let other_forbidden = split_paths
        .into_iter()
        .chain(protect_read_only_paths().map(PathBuf::from))
        .collect();
    merge_mount_paths(opts, PathMount::Other, threshold, &other_forbidden);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_similar_paths_works() {
        assert_eq!(
            merge_similar_paths(
                &[
                    PathBuf::from("/a/ab/ab1"),
                    PathBuf::from("/a/ab/ab2"),
                    PathBuf::from("/a/ab/ab3"),
                    PathBuf::from("/a/ab/ab4/abc")
                ],
                MergeConstraints {
                    threshold: NonZeroUsize::new(2).unwrap(),
                    forbidden: &HashSet::new()
                }
            ),
            vec![PathBuf::from("/a/ab")]
        );
        assert_eq!(
            merge_similar_paths(
                &[
                    PathBuf::from("/a1/ab/ab1"),
                    PathBuf::from("/a2/ab/ab2"),
                    PathBuf::from("/a3/ab/ab3")
                ],
                MergeConstraints {
                    threshold: NonZeroUsize::new(2).unwrap(),
                    forbidden: &HashSet::new()
                }
            ),
            vec![
                PathBuf::from("/a1/ab/ab1"),
                PathBuf::from("/a2/ab/ab2"),
                PathBuf::from("/a3/ab/ab3")
            ]
        );
        assert_eq!(
            merge_similar_paths(
                &[
                    PathBuf::from("/a/aa/ab1"),
                    PathBuf::from("/a/ab/ab2"),
                    PathBuf::from("/a/ac/ab3")
                ],
                MergeConstraints {
                    threshold: NonZeroUsize::new(2).unwrap(),
                    forbidden: &HashSet::new()
                }
            ),
            vec![PathBuf::from("/a")]
        );
        assert_eq!(
            merge_similar_paths(
                &[
                    PathBuf::from("/a/aa/ab1"),
                    PathBuf::from("/a/aa/ab2"),
                    PathBuf::from("/a/ab/ab3")
                ],
                MergeConstraints {
                    threshold: NonZeroUsize::new(2).unwrap(),
                    forbidden: &HashSet::new()
                }
            ),
            vec![PathBuf::from("/a/aa"), PathBuf::from("/a/ab")]
        );
        for threshold in [2, 5] {
            assert_eq!(
                merge_similar_paths(
                    &[
                        PathBuf::from("/a"),
                        PathBuf::from("/a/b"),
                        PathBuf::from("/a/b/c"),
                        PathBuf::from("/d/b/c"),
                    ],
                    MergeConstraints {
                        threshold: NonZeroUsize::new(threshold).unwrap(),
                        forbidden: &HashSet::new()
                    }
                ),
                vec![PathBuf::from("/a"), PathBuf::from("/d/b/c")]
            );
        }
    }

    #[test]
    fn merge_similar_paths_forbidden() {
        let paths = [
            PathBuf::from("/a/aa/1"),
            PathBuf::from("/a/aa/2"),
            PathBuf::from("/a/ab/1"),
            PathBuf::from("/a/ab/2"),
            PathBuf::from("/a/ac/1"),
        ];
        let threshold = NonZeroUsize::new(2).unwrap();
        for (forbidden, expected) in [
            (vec![], vec!["/a"]),
            (vec!["/a"], vec!["/a/aa", "/a/ab", "/a/ac"]),
            (
                vec!["/a", "/a/ab"],
                vec!["/a/aa", "/a/ab/1", "/a/ab/2", "/a/ac"],
            ),
            (
                vec!["/a", "/a/ab", "/a/ab/1"],
                vec!["/a/aa", "/a/ab/1", "/a/ab/2", "/a/ac"],
            ),
        ] {
            assert_eq!(
                merge_similar_paths(
                    &paths,
                    MergeConstraints {
                        threshold,
                        forbidden: &forbidden.into_iter().map(PathBuf::from).collect()
                    }
                ),
                expected.into_iter().map(PathBuf::from).collect::<Vec<_>>()
            );
        }
    }
}
