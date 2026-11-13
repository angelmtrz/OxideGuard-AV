use std::error::Error;
use std::fmt;
use std::path::Path;

/// Why a file's content could not be obtained for scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// The file exceeds the configured size limit.
    TooLarge { size: u64, limit: u64 },
    /// The path is a directory, a symbolic link, a junction or a device.
    /// Links are never followed (threat AM-05).
    NotRegularFile,
    /// The content is not stored on this machine (for example, a cloud
    /// placeholder). Reading it would download it.
    NotLocal,
    /// Any other failure, with the system's description.
    Io(String),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::TooLarge { size, limit } => {
                write!(f, "file is {size} bytes, over the {limit} byte limit")
            }
            ReadError::NotRegularFile => f.write_str("not a regular file"),
            ReadError::NotLocal => f.write_str("content is not stored locally"),
            ReadError::Io(message) => write!(f, "read error: {message}"),
        }
    }
}

impl Error for ReadError {}

/// What identifies one version of a file's content without reading it.
///
/// Two observations of a file with equal identities have the same content.
/// The path is deliberately absent: it changes when a file is renamed or
/// moved, while the content does not.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    /// Identifier of the volume, unique on the machine.
    pub volume: String,
    /// Identifier of the file within its volume.
    pub file_id: u64,
    pub size: u64,
    /// Last write time, in the file system's own units.
    pub last_write_time: u64,
    /// Change counter kept by the file system. Unlike the write time, a
    /// program cannot set it back after modifying the file.
    pub usn: i64,
}

/// A file that has been opened for scanning.
pub trait OpenedFile {
    /// `None` when the file system cannot identify the content reliably, in
    /// which case the file must be scanned every time.
    fn identity(&self) -> Option<&FileIdentity>;

    /// Reads the whole content.
    fn read(self: Box<Self>) -> Result<Vec<u8>, ReadError>;
}

/// Port that gives access to the files to scan.
///
/// The command-line scanner reads from disk; the real-time service will get
/// the content from the driver instead.
pub trait FileReader: Send + Sync {
    /// Opens the file and checks that it can be scanned, without reading it.
    fn open(&self, path: &Path) -> Result<Box<dyn OpenedFile>, ReadError>;
}
