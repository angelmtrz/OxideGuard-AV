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

/// Port that provides the content of a file to scan.
///
/// The command-line scanner reads from disk; the real-time service will get
/// the content from the driver instead.
pub trait FileReader: Send + Sync {
    fn read(&self, path: &Path) -> Result<Vec<u8>, ReadError>;
}
