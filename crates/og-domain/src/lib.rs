//! OxideGuard AV domain layer.
//!
//! Entities and the ports (traits) that the outer layers implement. This crate
//! performs no I/O and has no dependencies, so every other crate can depend on
//! it and it can be tested in isolation.

mod scan;

pub use scan::{Detection, ScanEngine, ScanError, Verdict};
