use std::fs;
use std::path::Path;

/// What the walker found at a path.
#[derive(Debug)]
pub enum WalkEvent<'a> {
    /// A regular file.
    File(&'a Path),
    /// A symbolic link or junction. It is reported and not followed.
    SkippedLink(&'a Path),
    /// A path that could not be inspected or listed.
    Error { path: &'a Path, message: String },
}

/// Visits every regular file under `root`, which may itself be a file.
///
/// Links and junctions are never followed, including `root`. Problems are
/// reported as events and the walk continues, so one unreadable folder does
/// not stop a scan. The order of the visits is not defined.
pub fn walk_files(root: &Path, visit: &mut dyn FnMut(WalkEvent<'_>)) {
    let metadata = match fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(error) => {
            visit(WalkEvent::Error {
                path: root,
                message: error.to_string(),
            });
            return;
        }
    };

    if metadata.file_type().is_symlink() {
        visit(WalkEvent::SkippedLink(root));
        return;
    }
    if metadata.is_file() {
        visit(WalkEvent::File(root));
        return;
    }

    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                visit(WalkEvent::Error {
                    path: &dir,
                    message: error.to_string(),
                });
                continue;
            }
        };

        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    visit(WalkEvent::Error {
                        path: &dir,
                        message: error.to_string(),
                    });
                    continue;
                }
            };

            let path = entry.path();
            // `DirEntry::file_type` describes the entry itself, not its target.
            match entry.file_type() {
                Ok(kind) if kind.is_symlink() => visit(WalkEvent::SkippedLink(&path)),
                Ok(kind) if kind.is_dir() => pending.push(path),
                Ok(kind) if kind.is_file() => visit(WalkEvent::File(&path)),
                Ok(_) => {}
                Err(error) => visit(WalkEvent::Error {
                    path: &path,
                    message: error.to_string(),
                }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;
    use std::path::PathBuf;

    #[derive(Default)]
    struct Found {
        files: Vec<PathBuf>,
        links: Vec<PathBuf>,
        errors: Vec<PathBuf>,
    }

    fn walk(root: &Path) -> Found {
        let mut found = Found::default();
        walk_files(root, &mut |event| match event {
            WalkEvent::File(path) => found.files.push(path.to_path_buf()),
            WalkEvent::SkippedLink(path) => found.links.push(path.to_path_buf()),
            WalkEvent::Error { path, .. } => found.errors.push(path.to_path_buf()),
        });
        found.files.sort();
        found
    }

    #[test]
    fn finds_files_in_nested_folders() {
        let dir = TestDir::new();
        let a = dir.write("a.txt", b"a");
        let b = dir.write("sub/b.txt", b"b");
        let c = dir.write("sub/deeper/c.txt", b"c");

        let found = walk(dir.path());

        assert_eq!(found.files, vec![a, b, c]);
        assert!(found.links.is_empty());
        assert!(found.errors.is_empty());
    }

    #[test]
    fn a_file_as_root_is_visited() {
        let dir = TestDir::new();
        let file = dir.write("only.txt", b"x");

        let found = walk(&file);

        assert_eq!(found.files, vec![file]);
    }

    #[test]
    fn an_empty_folder_has_no_files() {
        let dir = TestDir::new();

        let found = walk(dir.path());

        assert!(found.files.is_empty());
        assert!(found.errors.is_empty());
    }

    #[test]
    fn a_missing_root_is_reported_as_an_error() {
        let dir = TestDir::new();
        let missing = dir.path().join("missing");

        let found = walk(&missing);

        assert!(found.files.is_empty());
        assert_eq!(found.errors, vec![missing]);
    }

    #[cfg(windows)]
    #[test]
    fn junctions_are_reported_and_not_followed() {
        let outside = TestDir::new();
        outside.write("secret.txt", b"outside the scanned folder");
        let dir = TestDir::new();
        let inside = dir.write("inside.txt", b"x");
        let junction = dir.path().join("junction");
        crate::test_dir::create_junction(&junction, outside.path());

        let found = walk(dir.path());

        assert_eq!(found.files, vec![inside]);
        assert_eq!(found.links, vec![junction.clone()]);

        // A junction given directly as the root is not followed either.
        let found = walk(&junction);

        assert!(found.files.is_empty());
        assert_eq!(found.links, vec![junction]);
    }
}
