use std::error::Error;
use std::fmt;

use crate::event::{EventData, StoreError};
use crate::hash::Sha256;
use crate::time::Timestamp;

/// A version of the signatures that was installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureVersion {
    pub version: u64,
    /// Hash of the package file it came from.
    pub package_sha256: Sha256,
    pub rules_count: u64,
    pub published_at: Timestamp,
    pub installed_at: Timestamp,
}

/// Port for the record of installed signature versions.
pub trait SignatureVersionStore: Send + Sync {
    /// The version in use, if any was ever installed.
    fn active(&self) -> Result<Option<SignatureVersion>, StoreError>;

    /// Records the version as the one in use, in place of the previous one,
    /// together with its event: both or neither.
    fn activate(&self, version: &SignatureVersion, event: &EventData) -> Result<(), StoreError>;
}

/// What a signature package says about itself, once its signature checked
/// out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageInfo {
    pub version: u64,
    pub published_at: Timestamp,
    pub package_sha256: Sha256,
}

/// Why a package could not be installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    /// The package is not valid: bad signature, damaged, unknown format
    /// (threat AM-10). The text says why.
    Rejected(String),
    /// The rules in a validly signed package do not compile.
    Compile(String),
    Io(String),
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InstallError::Rejected(reason) => write!(f, "package rejected: {reason}"),
            InstallError::Compile(reason) => write!(f, "the rules do not compile: {reason}"),
            InstallError::Io(reason) => write!(f, "could not install the package: {reason}"),
        }
    }
}

impl Error for InstallError {}

/// Files of a version installed on disk but not yet in use.
pub trait InstalledFiles {
    fn rules_count(&self) -> u64;

    /// Keeps the files: the version is now in use.
    fn keep(self: Box<Self>);

    /// Removes the files, as if the installation had not happened.
    fn undo(self: Box<Self>);
}

/// Port that checks packages and lays their files on disk.
pub trait SignatureInstaller: Send + Sync {
    /// Checks the signature and the content of a package.
    fn inspect(&self, package: &[u8]) -> Result<PackageInfo, InstallError>;

    /// Checks the package again, compiles its rules and puts the files of its
    /// version in place, without touching the version in use.
    fn install(&self, package: &[u8]) -> Result<Box<dyn InstalledFiles>, InstallError>;

    /// Removes the files of every version not listed. Failures only leave
    /// disk space in use, so they are not reported.
    fn remove_others(&self, keep: &[u64]);
}
