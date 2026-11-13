//! OxideGuard AV domain layer.
//!
//! Entities and the ports (traits) that the outer layers implement. This crate
//! performs no I/O and has no dependencies, so every other crate can depend on
//! it and it can be tested in isolation.

mod cache;
mod file;
mod hash;
mod scan;

pub use cache::{CacheError, CleanCache, SignatureSetId};
pub use file::{FileIdentity, FileReader, OpenedFile, ReadError};
pub use hash::{HashBlocklist, Sha256};
pub use scan::{Detection, ScanEngine, ScanError, Verdict};
