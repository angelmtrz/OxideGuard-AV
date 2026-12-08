//! SQLite storage for OxideGuard AV.
//!
//! There are two database files with different guarantees:
//!
//! - `state.db` holds what must not be lost: quarantine, events, exclusions,
//!   licence and settings. It is written durably, and a damaged file is
//!   reported, never silently replaced.
//! - `cache.db` holds the clean-file cache. It can always be rebuilt by
//!   scanning again, so it is written without waiting for the disk and a
//!   damaged file is simply deleted and recreated.

mod clean_cache;
mod connection;
mod events;
mod exclusions;
mod quarantine;
mod scan_jobs;
mod settings;
mod signature_versions;
mod state;

#[cfg(test)]
mod test_dir;

pub use clean_cache::{OpenedCleanCache, SqliteCleanCache};
pub use connection::DbError;
pub use state::StateDb;
