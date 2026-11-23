//! Signature packages for OxideGuard AV (RF-06).
//!
//! A package carries the YARA rules and the list of known hashes in one
//! file, with a manifest signed with Ed25519. Nothing in a package is used
//! before the signature and the hash of every part have been checked.
//!
//! Layout:
//!
//! ```text
//! "OGSIGPK1"                 8 bytes, mark and format version
//! manifest length            u32, little endian
//! manifest                   UTF-8 text, see `manifest.rs`
//! signature                  64 bytes, Ed25519 over everything above
//! parts                      the content of each part, in manifest order
//! ```
//!
//! The parts are stored obfuscated: Microsoft Defender deletes files that
//! hold YARA rules in clear. The obfuscation hides nothing from a person; the
//! manifest's hashes are of the clear content.

mod hex;
mod keys;
mod manifest;
mod obfuscation;
mod package;

pub use keys::{KeyError, SigningKey, TrustedKey, parse_key_list, trusted_keys};
pub use manifest::{MAX_VERSION, Manifest, PartEntry, PartKind};
pub use package::{PackageError, PartData, VerifiedPackage, build_package, verify_package};

/// Keys for tests. The private part is public, so these keys are trusted
/// only by debug builds.
pub mod testing {
    pub use crate::keys::{TEST_KEY_ID, test_signing_key};
}
