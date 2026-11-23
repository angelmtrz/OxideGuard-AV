use std::error::Error;
use std::fmt;
use std::path::Path;

use crate::event::{EventData, StoreError};
use crate::hash::Sha256;
use crate::time::Timestamp;

/// Identifier of a quarantined item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuarantineId(pub i64);

/// What became of a quarantined file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuarantineStatus {
    /// Held in the vault.
    Quarantined,
    /// Returned to the user.
    Restored,
    /// Deleted for good.
    Deleted,
    /// The copy in the vault is damaged and cannot be recovered.
    Corrupt,
}

impl QuarantineStatus {
    pub const ALL: [QuarantineStatus; 4] = [
        QuarantineStatus::Quarantined,
        QuarantineStatus::Restored,
        QuarantineStatus::Deleted,
        QuarantineStatus::Corrupt,
    ];

    /// Stable name, used for storage.
    pub fn as_str(self) -> &'static str {
        match self {
            QuarantineStatus::Quarantined => "quarantined",
            QuarantineStatus::Restored => "restored",
            QuarantineStatus::Deleted => "deleted",
            QuarantineStatus::Corrupt => "corrupt",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|status| status.as_str() == name)
    }
}

/// A file about to be recorded as quarantined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewQuarantineItem {
    pub original_path: String,
    /// Name of the encrypted copy in the vault.
    pub vault_name: String,
    pub sha256: Sha256,
    pub file_size: u64,
    pub threat_name: String,
    pub quarantined_at: Timestamp,
}

/// A file that is, or was, in quarantine (RF-05).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineItem {
    pub id: QuarantineId,
    pub original_path: String,
    pub vault_name: String,
    pub sha256: Sha256,
    pub file_size: u64,
    pub threat_name: String,
    pub status: QuarantineStatus,
    pub quarantined_at: Timestamp,
    /// When it left the `Quarantined` status.
    pub resolved_at: Option<Timestamp>,
}

/// Port for the record of quarantined files.
///
/// Every change comes with the event that tells it in the history; the store
/// writes both or neither.
pub trait QuarantineStore: Send + Sync {
    fn add(&self, item: &NewQuarantineItem, event: &EventData) -> Result<QuarantineId, StoreError>;

    /// Forgets an item that was recorded but whose file could not be taken
    /// out of circulation after all. Returns false if there is no such item.
    fn abandon(&self, id: QuarantineId, event: &EventData) -> Result<bool, StoreError>;

    /// Moves an item out of the `Quarantined` status. Returns false, and
    /// records nothing, if there is no such item in that status.
    fn resolve(
        &self,
        id: QuarantineId,
        status: QuarantineStatus,
        at: Timestamp,
        event: &EventData,
    ) -> Result<bool, StoreError>;

    fn get(&self, id: QuarantineId) -> Result<Option<QuarantineItem>, StoreError>;

    /// Every item, newest first.
    fn list(&self) -> Result<Vec<QuarantineItem>, StoreError>;
}

/// Why the vault could not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// The path is a directory, a symbolic link, a junction or a device.
    /// Links are never followed (threat AM-05).
    NotRegularFile,
    /// The file no longer has the content that was detected. Scan it again.
    Changed,
    /// There is no copy with that name in the vault.
    NotFound,
    /// The copy in the vault is damaged.
    Corrupt,
    /// A file already exists where the restored one would go. It is never
    /// overwritten.
    DestinationExists,
    /// The destination is not an absolute path, or one of its folders is a
    /// symbolic link, a junction or a mount point (threat AM-04).
    UnsafeDestination,
    /// The folder that would hold the restored file does not exist.
    MissingFolder,
    /// Any other failure, with the system's description.
    Io(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::NotRegularFile => f.write_str("not a regular file"),
            VaultError::Changed => f.write_str("the file changed after it was detected"),
            VaultError::NotFound => f.write_str("the copy is not in the vault"),
            VaultError::Corrupt => f.write_str("the copy in the vault is damaged"),
            VaultError::DestinationExists => f.write_str("the destination file already exists"),
            VaultError::UnsafeDestination => {
                f.write_str("the destination path goes through a link or junction")
            }
            VaultError::MissingFolder => f.write_str("the destination folder does not exist"),
            VaultError::Io(message) => write!(f, "quarantine vault error: {message}"),
        }
    }
}

impl Error for VaultError {}

/// A file that has a verified copy in the vault and still exists in its
/// original place.
pub trait IsolatedFile {
    /// Name of the copy in the vault.
    fn vault_name(&self) -> &str;

    /// Size of the original content.
    fn size(&self) -> u64;

    /// Deletes the original. If that fails, the copy in the vault is
    /// discarded and the original is left as it was.
    fn remove_original(self: Box<Self>) -> Result<(), VaultError>;

    /// Discards the copy in the vault and leaves the original as it was.
    fn discard(self: Box<Self>);
}

/// Port for the place where quarantined files are kept, in a form that can
/// neither run nor be recognized by other security products.
pub trait QuarantineVault: Send + Sync {
    /// Copies the file into the vault and checks that the copy can be read
    /// back and has the expected content. The original is not touched.
    fn isolate(&self, path: &Path, expected: &Sha256) -> Result<Box<dyn IsolatedFile>, VaultError>;

    /// Deletes a copy from the vault for good.
    fn delete(&self, vault_name: &str) -> Result<(), VaultError>;

    /// Writes the content of a copy to a new file at `destination`, which
    /// must not exist, and checks it has the expected hash. The copy stays
    /// in the vault.
    ///
    /// The file is written with the identity of the calling process, so the
    /// caller decides whose permissions apply.
    fn restore(
        &self,
        vault_name: &str,
        expected: &Sha256,
        destination: &Path,
    ) -> Result<Box<dyn RestoredFile>, VaultError>;
}

/// A file restored from the vault, not yet confirmed.
pub trait RestoredFile {
    /// Keeps the restored file.
    fn keep(self: Box<Self>);

    /// Deletes the restored file, as if the restore had not happened.
    fn undo(self: Box<Self>);
}

/// True for a path inside the Windows folder of any drive.
///
/// A faulty signature that matched system files would otherwise take them
/// away and leave the machine unusable (threat AM-12). The check is made on
/// the text alone; a path that is not valid text is treated as protected.
pub fn is_system_path(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return true;
    };
    let text = text.replace('/', "\\").to_lowercase();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);

    // Skips the drive, or the server and share of a network path.
    let below_root = match text.strip_prefix(r"\\") {
        Some(network) => network.splitn(3, '\\').nth(2).unwrap_or_default(),
        None => text.split_once('\\').map_or("", |(_, rest)| rest),
    };
    below_root == "windows" || below_root.starts_with(r"windows\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_names_round_trip() {
        for status in QuarantineStatus::ALL {
            assert_eq!(QuarantineStatus::parse(status.as_str()), Some(status));
        }
        assert_eq!(QuarantineStatus::parse("gone"), None);
    }

    #[test]
    fn the_windows_folder_is_a_system_path() {
        for path in [
            r"C:\Windows\System32\ntdll.dll",
            r"c:\WINDOWS\notepad.exe",
            r"C:\Windows",
            "D:/Windows/Temp/a.exe",
            r"\\?\C:\Windows\System32\drivers\a.sys",
            // The system drive of another machine, reached over the network.
            r"\\servidor\C$\Windows\System32\a.dll",
        ] {
            assert!(is_system_path(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn other_folders_are_not_system_paths() {
        for path in [
            r"C:\Users\Ana\Downloads\a.exe",
            r"C:\WindowsApps\a.exe",
            r"C:\datos\Windows\a.exe",
            r"\\servidor\compartido\datos\Windows\a.exe",
            r"C:\Program Files\App\a.exe",
        ] {
            assert!(!is_system_path(Path::new(path)), "{path}");
        }
    }
}
