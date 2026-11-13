use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::Path;

use og_domain::{FileIdentity, FileReader, OpenedFile, ReadError};

/// Default size limit for a file to be read into memory: 100 MB.
pub const DEFAULT_MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

/// Opens files on disk and reads them whole into memory, up to a size limit.
pub struct FsFileReader {
    max_size: u64,
}

impl FsFileReader {
    pub fn new(max_size: u64) -> Self {
        Self { max_size }
    }
}

impl Default for FsFileReader {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FILE_SIZE)
    }
}

impl FileReader for FsFileReader {
    fn open(&self, path: &Path) -> Result<Box<dyn OpenedFile>, ReadError> {
        let file = open_without_following(path).map_err(io_error)?;

        // Checked on the open handle, not on the path, so the file cannot be
        // swapped for a link between the check and the read.
        let metadata = file.metadata().map_err(io_error)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(ReadError::NotRegularFile);
        }
        if !is_stored_locally(&metadata) {
            return Err(ReadError::NotLocal);
        }

        let size = metadata.len();
        if size > self.max_size {
            return Err(ReadError::TooLarge {
                size,
                limit: self.max_size,
            });
        }

        let identity = identity(&file, &metadata);
        Ok(Box::new(FsOpenedFile {
            file,
            size,
            max_size: self.max_size,
            identity,
        }))
    }
}

struct FsOpenedFile {
    file: File,
    size: u64,
    max_size: u64,
    identity: Option<FileIdentity>,
}

impl OpenedFile for FsOpenedFile {
    fn identity(&self) -> Option<&FileIdentity> {
        self.identity.as_ref()
    }

    fn read(self: Box<Self>) -> Result<Vec<u8>, ReadError> {
        // The file may grow after the size check, so the read itself is
        // capped one byte past the limit to detect it.
        let mut data = Vec::with_capacity(self.size as usize);
        self.file
            .take(self.max_size.saturating_add(1))
            .read_to_end(&mut data)
            .map_err(io_error)?;
        if data.len() as u64 > self.max_size {
            return Err(ReadError::TooLarge {
                size: data.len() as u64,
                limit: self.max_size,
            });
        }

        Ok(data)
    }
}

fn io_error(error: io::Error) -> ReadError {
    ReadError::Io(error.to_string())
}

#[cfg(windows)]
fn open_without_following(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;

    // Opens the link itself instead of its target.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    File::options()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(not(windows))]
fn open_without_following(path: &Path) -> io::Result<File> {
    // OxideGuard targets Windows. Elsewhere (development only) the link check
    // is done on the path before opening.
    if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(io::Error::other("symbolic links are not followed"));
    }
    File::open(path)
}

/// False for files whose content would have to be fetched, such as cloud
/// placeholders: reading them would download every file in the folder.
#[cfg(windows)]
fn is_stored_locally(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
    const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    const NOT_LOCAL: u32 = FILE_ATTRIBUTE_OFFLINE
        | FILE_ATTRIBUTE_RECALL_ON_OPEN
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;

    metadata.file_attributes() & NOT_LOCAL == 0
}

#[cfg(not(windows))]
fn is_stored_locally(_metadata: &Metadata) -> bool {
    true
}

/// Identity for the clean-file cache. Only NTFS volumes with a change journal
/// provide one; files elsewhere are scanned every time.
#[cfg(windows)]
fn identity(file: &File, metadata: &Metadata) -> Option<FileIdentity> {
    use std::os::windows::fs::MetadataExt;

    let reference = og_infra_windows::ntfs_file_ref(file)?;
    Some(FileIdentity {
        volume: reference.volume,
        file_id: reference.file_id,
        size: metadata.len(),
        last_write_time: metadata.last_write_time(),
        usn: reference.usn,
    })
}

#[cfg(not(windows))]
fn identity(_file: &File, _metadata: &Metadata) -> Option<FileIdentity> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;

    fn read(reader: &FsFileReader, path: &Path) -> Result<Vec<u8>, ReadError> {
        reader.open(path)?.read()
    }

    #[test]
    fn reads_the_whole_file() {
        let dir = TestDir::new();
        let path = dir.write("sample.txt", b"hello");

        let data = read(&FsFileReader::default(), &path).unwrap();

        assert_eq!(data, b"hello");
    }

    #[test]
    fn reads_an_empty_file() {
        let dir = TestDir::new();
        let path = dir.write("empty.txt", b"");

        let data = read(&FsFileReader::default(), &path).unwrap();

        assert!(data.is_empty());
    }

    #[test]
    fn a_file_at_the_limit_is_read() {
        let dir = TestDir::new();
        let path = dir.write("exact.bin", &[7u8; 16]);

        let data = read(&FsFileReader::new(16), &path).unwrap();

        assert_eq!(data.len(), 16);
    }

    #[test]
    fn a_file_over_the_limit_is_rejected_when_opened() {
        let dir = TestDir::new();
        let path = dir.write("big.bin", &[7u8; 17]);

        let result = FsFileReader::new(16).open(&path).map(|_| ());

        assert_eq!(
            result,
            Err(ReadError::TooLarge {
                size: 17,
                limit: 16
            })
        );
    }

    #[test]
    fn a_missing_file_is_an_io_error() {
        let dir = TestDir::new();

        let result = read(&FsFileReader::default(), &dir.path().join("missing.txt"));

        assert!(matches!(result, Err(ReadError::Io(_))));
    }

    #[test]
    fn a_directory_is_not_read() {
        let dir = TestDir::new();

        let result = read(&FsFileReader::default(), dir.path());

        assert!(result.is_err());
    }

    #[cfg(windows)]
    mod identity {
        use super::*;
        use std::fs;

        fn identity_of(path: &Path) -> FileIdentity {
            FsFileReader::default()
                .open(path)
                .unwrap()
                .identity()
                .cloned()
                .expect("the temporary folder is on NTFS with a change journal")
        }

        #[test]
        fn an_unchanged_file_keeps_its_identity() {
            let dir = TestDir::new();
            let path = dir.write("same.txt", b"content");

            assert_eq!(identity_of(&path), identity_of(&path));
        }

        #[test]
        fn a_renamed_file_keeps_its_identity() {
            let dir = TestDir::new();
            let path = dir.write("old-name.txt", b"content");
            let before = identity_of(&path);

            let renamed = dir.path().join("new-name.txt");
            fs::rename(&path, &renamed).unwrap();
            let after = identity_of(&renamed);

            assert_eq!(after.volume, before.volume);
            assert_eq!(after.file_id, before.file_id);
        }

        /// The case the change counter exists for: malware rewrites a file
        /// already found clean, keeps its size and puts the old date back.
        #[test]
        fn restoring_size_and_write_time_does_not_restore_the_identity() {
            let dir = TestDir::new();
            let path = dir.write("target.bin", b"clean content!!");
            let before = identity_of(&path);
            let original_time = fs::metadata(&path).unwrap().modified().unwrap();

            fs::write(&path, b"EVIL content!!!").unwrap();
            File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(original_time)
                .unwrap();
            let after = identity_of(&path);

            assert_eq!(after.size, before.size);
            assert_eq!(after.last_write_time, before.last_write_time);
            assert_ne!(after.usn, before.usn);
            assert_ne!(after, before);
        }
    }
}
