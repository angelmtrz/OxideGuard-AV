//! Local file system adapters for OxideGuard AV.
//!
//! Nothing in this crate follows symbolic links or junctions: a scanner that
//! follows them can be steered into files outside the requested folder
//! (threat AM-05).

mod reader;
mod sealed;
mod signatures;
mod vault;
mod walk;

#[cfg(test)]
mod test_dir;

pub use reader::{DEFAULT_MAX_FILE_SIZE, FsFileReader};
pub use sealed::{KeyFile, SealError, SealingKey};
pub use signatures::{MemoryHashBlocklist, RuleSource, SignatureError, load_rule_sources};
pub use vault::FsQuarantineVault;
pub use walk::{WalkEvent, walk_files, walk_files_while};
