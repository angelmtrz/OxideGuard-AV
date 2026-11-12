//! OxideGuard AV application layer.
//!
//! Use cases. They depend only on the domain and receive their collaborators
//! through its ports, so they can be tested without a real engine or database.

mod scan_data;

pub use scan_data::ScanData;
