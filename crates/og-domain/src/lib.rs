//! OxideGuard AV domain layer.
//!
//! Entities and the ports (traits) that the outer layers implement. This crate
//! performs no I/O and has no dependencies, so every other crate can depend on
//! it and it can be tested in isolation.

mod cache;
mod event;
mod exclusion;
mod file;
mod hash;
mod quarantine;
mod scan;
mod scan_job;
mod settings;
mod signatures;
mod time;

pub use cache::{CacheError, CleanCache, SignatureSetId};
pub use event::{
    Event, EventData, EventFilter, EventId, EventKind, EventLog, EventPage, Severity, StoreError,
};
pub use exclusion::{
    Exclusion, ExclusionError, ExclusionId, ExclusionKind, ExclusionListing, ExclusionSet,
    ExclusionStore, NewExclusion, StoredExclusion,
};
pub use file::{FileIdentity, FileReader, OpenedFile, ReadError};
pub use hash::{HashBlocklist, Sha256};
pub use quarantine::{
    IsolatedFile, NewQuarantineItem, QuarantineId, QuarantineItem, QuarantineStatus,
    QuarantineStore, QuarantineVault, RestoredFile, VaultError, is_system_path,
};
pub use scan::{Detection, ScanEngine, ScanError, Verdict};
pub use scan_job::{ScanJob, ScanJobId, ScanJobStore, ScanKind, ScanStatus};
pub use settings::{SETTING_UPDATE_URL, SETTING_USN_CURSOR_PREFIX, SettingStore};
pub use signatures::{
    InstallError, InstalledFiles, PackageInfo, SignatureInstaller, SignatureVersion,
    SignatureVersionStore,
};
pub use time::Timestamp;
