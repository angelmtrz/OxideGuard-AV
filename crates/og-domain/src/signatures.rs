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

impl SignatureVersion {
    /// Signatures published longer ago than this are out of date: the
    /// dashboard warns about them (RF-09, HU-15).
    pub const MAX_AGE_DAYS: u64 = 7;

    /// Whole days since publication. A publication date in the future, as a
    /// wrong clock could give, counts as zero.
    pub fn age_days(&self, now: Timestamp) -> u64 {
        let seconds = now.unix_seconds() - self.published_at.unix_seconds();
        u64::try_from(seconds / 86_400).unwrap_or(0)
    }

    pub fn is_stale(&self, now: Timestamp) -> bool {
        self.age_days(now) > Self::MAX_AGE_DAYS
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn published(text: &str) -> SignatureVersion {
        SignatureVersion {
            version: 1,
            package_sha256: Sha256::from_bytes([0; 32]),
            rules_count: 1,
            published_at: Timestamp::parse(text).unwrap(),
            installed_at: Timestamp::parse(text).unwrap(),
        }
    }

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).unwrap()
    }

    #[test]
    fn signatures_are_stale_after_seven_whole_days() {
        let version = published("2026-12-01T10:00:00Z");

        assert_eq!(version.age_days(at("2026-12-01T23:00:00Z")), 0);
        assert_eq!(version.age_days(at("2026-12-08T10:00:00Z")), 7);
        assert!(!version.is_stale(at("2026-12-09T09:59:59Z")));
        assert!(version.is_stale(at("2026-12-09T10:00:00Z")));
    }

    #[test]
    fn a_date_in_the_future_counts_as_new() {
        let version = published("2026-12-10T00:00:00Z");

        assert_eq!(version.age_days(at("2026-12-01T00:00:00Z")), 0);
        assert!(!version.is_stale(at("2026-12-01T00:00:00Z")));
    }
}
