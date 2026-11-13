use std::error::Error;
use std::fmt;

use crate::file::FileIdentity;
use crate::hash::Sha256;

/// Fingerprint of everything that decides a verdict: the rules and the list
/// of known hashes. A verdict is only valid for the signature set that
/// produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignatureSetId(Sha256);

impl SignatureSetId {
    pub const fn new(fingerprint: Sha256) -> Self {
        Self(fingerprint)
    }

    pub fn as_sha256(&self) -> &Sha256 {
        &self.0
    }
}

/// The cache could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheError(pub String);

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "clean-file cache error: {}", self.0)
    }
}

impl Error for CacheError {}

/// Port for the cache of files already found clean (RF-07).
///
/// Only clean verdicts are stored. A malicious file is dealt with when it is
/// found, so there is nothing to remember about it.
pub trait CleanCache: Send + Sync {
    /// Returns the content hash if this exact version of the file was found
    /// clean with this exact signature set.
    fn lookup(
        &self,
        file: &FileIdentity,
        signatures: &SignatureSetId,
    ) -> Result<Option<Sha256>, CacheError>;

    /// Remembers that this version of the file is clean, replacing whatever
    /// was stored for the file before.
    fn record_clean(
        &self,
        file: &FileIdentity,
        sha256: &Sha256,
        signatures: &SignatureSetId,
    ) -> Result<(), CacheError>;
}
