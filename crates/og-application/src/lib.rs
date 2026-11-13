//! OxideGuard AV application layer.
//!
//! Use cases. They receive their collaborators through the domain ports, so
//! they can be tested without a real engine, file system or database.

mod scan_file;

pub use scan_file::{FileReport, ScanFile, ScanFileError, signature_set_id};
