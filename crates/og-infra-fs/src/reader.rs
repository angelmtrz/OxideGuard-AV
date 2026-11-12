use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::Path;

use og_domain::{FileReader, ReadError};

/// Default size limit for a file to be read into memory: 100 MB.
pub const DEFAULT_MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

/// Reads files from disk, whole and into memory, up to a size limit.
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
    fn read(&self, path: &Path) -> Result<Vec<u8>, ReadError> {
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

        // The file may grow after the size check, so the read itself is
        // capped one byte past the limit to detect it.
        let mut data = Vec::with_capacity(size as usize);
        file.take(self.max_size.saturating_add(1))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;

    #[test]
    fn reads_the_whole_file() {
        let dir = TestDir::new();
        let path = dir.write("sample.txt", b"hello");

        let data = FsFileReader::default().read(&path).unwrap();

        assert_eq!(data, b"hello");
    }

    #[test]
    fn reads_an_empty_file() {
        let dir = TestDir::new();
        let path = dir.write("empty.txt", b"");

        let data = FsFileReader::default().read(&path).unwrap();

        assert!(data.is_empty());
    }

    #[test]
    fn a_file_at_the_limit_is_read() {
        let dir = TestDir::new();
        let path = dir.write("exact.bin", &[7u8; 16]);

        let data = FsFileReader::new(16).read(&path).unwrap();

        assert_eq!(data.len(), 16);
    }

    #[test]
    fn a_file_over_the_limit_is_rejected() {
        let dir = TestDir::new();
        let path = dir.write("big.bin", &[7u8; 17]);

        let result = FsFileReader::new(16).read(&path);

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

        let result = FsFileReader::default().read(&dir.path().join("missing.txt"));

        assert!(matches!(result, Err(ReadError::Io(_))));
    }

    #[test]
    fn a_directory_is_not_read() {
        let dir = TestDir::new();

        let result = FsFileReader::default().read(dir.path());

        assert!(result.is_err());
    }
}
