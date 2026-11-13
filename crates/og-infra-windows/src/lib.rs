//! Wrappers over Windows APIs that the standard library does not cover.
//!
//! This is the only crate in the workspace that contains `unsafe` code. Its
//! public functions are safe and take standard library types, so callers
//! cannot misuse a raw handle.

use std::fs::File;

#[cfg(windows)]
mod ntfs;

/// How NTFS identifies a file and the last change made to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsFileRef {
    /// GUID of the volume and identifier of its change journal, as
    /// `guid/journal`. USNs are only comparable within one journal.
    pub volume: String,
    /// File reference number: unique within the volume while the file exists.
    pub file_id: u64,
    /// Update sequence number of the last change recorded for the file. It is
    /// zero for a file not modified since the journal was created.
    pub usn: i64,
}

/// Returns the NTFS reference of an open file.
///
/// `None` means the file cannot be identified reliably: it is not on NTFS,
/// the volume keeps no change journal, or the system refused the query.
#[cfg(windows)]
pub fn ntfs_file_ref(file: &File) -> Option<NtfsFileRef> {
    ntfs::file_ref(file)
}

/// Always `None` outside Windows.
#[cfg(not(windows))]
pub fn ntfs_file_ref(_file: &File) -> Option<NtfsFileRef> {
    None
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct TempFile(PathBuf);

    impl TempFile {
        fn new(name: &str, content: &[u8]) -> Self {
            let path =
                std::env::temp_dir().join(format!("og-windows-{}-{name}", std::process::id()));
            fs::write(&path, content).unwrap();
            Self(path)
        }

        fn file_ref(&self) -> NtfsFileRef {
            let file = File::open(&self.0).unwrap();
            ntfs_file_ref(&file).expect("the temporary folder is on NTFS with a change journal")
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn a_file_has_a_stable_reference() {
        let temp = TempFile::new("stable.txt", b"content");

        let first = temp.file_ref();
        let second = temp.file_ref();

        assert_eq!(first, second);
        // A GUID, a slash and 16 hexadecimal digits.
        assert_eq!(first.volume.len(), 36 + 1 + 16, "{}", first.volume);
    }

    /// Files laid down before the journal existed, like most of Windows, have
    /// a USN of zero and must still be identified.
    #[test]
    fn a_system_file_never_modified_is_identified() {
        let system_root = std::env::var_os("SystemRoot").expect("SystemRoot is set");
        let path = PathBuf::from(system_root)
            .join("System32")
            .join("ntdll.dll");
        let file = File::open(path).unwrap();

        let reference = ntfs_file_ref(&file);

        assert!(reference.is_some());
    }

    #[test]
    fn different_files_have_different_ids_on_the_same_volume() {
        let a = TempFile::new("a.txt", b"a");
        let b = TempFile::new("b.txt", b"b");

        let (a, b) = (a.file_ref(), b.file_ref());

        assert_eq!(a.volume, b.volume);
        assert_ne!(a.file_id, b.file_id);
    }

    #[test]
    fn modifying_a_file_changes_its_usn() {
        let temp = TempFile::new("changed.txt", b"before");
        let before = temp.file_ref();

        fs::write(&temp.0, b"after!").unwrap();
        let after = temp.file_ref();

        assert_eq!(after.file_id, before.file_id);
        assert_ne!(after.usn, before.usn);
    }
}
