//! OxideGuard AV application layer.
//!
//! Use cases. They receive their collaborators through the domain ports, so
//! they can be tested without a real engine, file system or database.

mod exclusions;
mod export_events;
mod quarantine;
mod scan_file;
mod update_signatures;

pub use exclusions::{ManageExclusions, ManageExclusionsError, SharedExclusions};
pub use export_events::{ExportError, export_events_csv};
pub use quarantine::{
    DeleteQuarantined, DeleteQuarantinedError, QuarantineError, QuarantineFile, QuarantineRequest,
    RestoreQuarantined, RestoreQuarantinedError, RestoreRequest, Restored, detection_event,
};
pub use scan_file::{FileReport, ScanFile, ScanFileError, signature_set_id};
pub use update_signatures::{UpdateError, UpdateSignatures};
