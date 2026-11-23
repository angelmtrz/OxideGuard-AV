use std::error::Error;
use std::fmt;

use ed25519_dalek::Signature;
use og_domain::{Sha256, Timestamp};
use sha2::Digest;

use crate::keys::{SigningKey, TrustedKey};
use crate::manifest::{Manifest, PartEntry, PartKind};
use crate::obfuscation;

const MAGIC: &[u8; 8] = b"OGSIGPK1";
/// Start of the mark shared by every format version.
const MAGIC_FAMILY: &[u8; 7] = b"OGSIGPK";
const LENGTH_SIZE: usize = 4;
const SIGNATURE_SIZE: usize = 64;
const MAX_MANIFEST_SIZE: usize = 256 * 1024;
/// Largest package accepted, so a corrupt length cannot exhaust memory.
pub(crate) const MAX_PACKAGE_SIZE: u64 = 512 * 1024 * 1024;

/// Why a package was refused. Nothing from a refused package may be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageError {
    /// Not a package, or a damaged one.
    Malformed(&'static str),
    /// A package of a format this program does not know.
    UnsupportedFormat,
    TooLarge,
    /// The program has no key to check signatures with.
    NoTrustedKeys,
    /// No trusted key produced the signature (threat AM-10).
    BadSignature,
    InvalidPartName(String),
    /// A package without rules would leave the machine without protection.
    NoRules,
    /// The content of a part is not the one the manifest describes.
    PartMismatch(String),
}

impl fmt::Display for PackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PackageError::Malformed(reason) => write!(f, "malformed package: {reason}"),
            PackageError::UnsupportedFormat => f.write_str("unsupported package format"),
            PackageError::TooLarge => f.write_str("package too large"),
            PackageError::NoTrustedKeys => f.write_str("no trusted signing keys configured"),
            PackageError::BadSignature => f.write_str("invalid signature"),
            PackageError::InvalidPartName(name) => write!(f, "invalid part name: {name}"),
            PackageError::NoRules => f.write_str("the package has no rules"),
            PackageError::PartMismatch(name) => {
                write!(f, "part {name} does not match the manifest")
            }
        }
    }
}

impl Error for PackageError {}

/// One part of a package, in clear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartData {
    pub name: String,
    pub data: Vec<u8>,
}

/// A package whose signature and parts have all been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPackage {
    pub manifest: Manifest,
    /// In manifest order.
    pub parts: Vec<PartData>,
    /// Hash of the whole package file.
    pub sha256: Sha256,
}

impl VerifiedPackage {
    pub fn version(&self) -> u64 {
        self.manifest.version
    }

    /// The parts of one kind, in manifest order.
    pub fn parts_of(&self, kind: PartKind) -> impl Iterator<Item = &PartData> {
        self.parts
            .iter()
            .filter(move |part| PartKind::of(&part.name) == Some(kind))
    }

    /// The list of known hashes, empty if the package has none.
    pub fn hash_list(&self) -> &[u8] {
        self.parts_of(PartKind::Hashes)
            .next()
            .map_or(&[][..], |part| &part.data[..])
    }
}

fn sha256(data: &[u8]) -> Sha256 {
    Sha256::from_bytes(sha2::Sha256::digest(data).into())
}

/// Builds and signs a package.
///
/// This only checks the format. That the rules compile and the hash list is
/// well formed is checked by the signing tool, which knows the engine.
pub fn build_package(
    version: u64,
    published_at: Timestamp,
    key_id: &str,
    key: &SigningKey,
    parts: &[PartData],
) -> Result<Vec<u8>, PackageError> {
    let manifest = Manifest {
        version,
        published_at,
        key_id: key_id.to_owned(),
        parts: parts
            .iter()
            .map(|part| PartEntry {
                name: part.name.clone(),
                size: part.data.len() as u64,
                sha256: sha256(&part.data),
            })
            .collect(),
    };
    manifest.validate()?;
    let text = manifest.to_text();
    if text.len() > MAX_MANIFEST_SIZE {
        return Err(PackageError::TooLarge);
    }

    let content_size: u64 = parts.iter().map(|part| part.data.len() as u64).sum();
    let total = (MAGIC.len() + LENGTH_SIZE + text.len() + SIGNATURE_SIZE) as u64 + content_size;
    if total > MAX_PACKAGE_SIZE {
        return Err(PackageError::TooLarge);
    }

    let mut package = Vec::with_capacity(total as usize);
    package.extend_from_slice(MAGIC);
    package.extend_from_slice(&(text.len() as u32).to_le_bytes());
    package.extend_from_slice(text.as_bytes());
    let signature = key.sign(&package);
    package.extend_from_slice(&signature);
    for (index, part) in parts.iter().enumerate() {
        let start = package.len();
        package.extend_from_slice(&part.data);
        obfuscation::apply(index as u32, &mut package[start..]);
    }
    Ok(package)
}

/// Checks a package and returns its content.
///
/// The signature is checked before anything in the manifest is trusted, and
/// every part is checked against the hash the manifest gives for it.
pub fn verify_package(
    package: &[u8],
    keys: &[TrustedKey],
) -> Result<VerifiedPackage, PackageError> {
    if keys.is_empty() {
        return Err(PackageError::NoTrustedKeys);
    }
    if package.len() as u64 > MAX_PACKAGE_SIZE {
        return Err(PackageError::TooLarge);
    }
    if !package.starts_with(MAGIC_FAMILY) {
        return Err(PackageError::Malformed("not a signature package"));
    }
    if !package.starts_with(MAGIC) {
        return Err(PackageError::UnsupportedFormat);
    }

    let length_end = MAGIC.len() + LENGTH_SIZE;
    let length = package
        .get(MAGIC.len()..length_end)
        .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap_or_default()) as usize)
        .ok_or(PackageError::Malformed("truncated header"))?;
    if length > MAX_MANIFEST_SIZE {
        return Err(PackageError::Malformed("manifest too large"));
    }
    let signed_end = length_end + length;
    let signature_end = signed_end + SIGNATURE_SIZE;
    if package.len() < signature_end {
        return Err(PackageError::Malformed("truncated manifest or signature"));
    }

    let signature: [u8; SIGNATURE_SIZE] = package[signed_end..signature_end]
        .try_into()
        .map_err(|_| PackageError::Malformed("truncated signature"))?;
    let signature = Signature::from_bytes(&signature);
    let signed = &package[..signed_end];
    let signer = keys
        .iter()
        .find(|trusted| trusted.key.verify_strict(signed, &signature).is_ok())
        .ok_or(PackageError::BadSignature)?;

    let text = std::str::from_utf8(&package[length_end..signed_end])
        .map_err(|_| PackageError::Malformed("the manifest is not UTF-8"))?;
    let manifest = Manifest::parse(text)?;
    // The id is inside the signed text, so this only fails if the publisher
    // signed with a key other than the one it named.
    if manifest.key_id != signer.id {
        return Err(PackageError::BadSignature);
    }

    let content = &package[signature_end..];
    let expected_size = manifest
        .parts
        .iter()
        .try_fold(0u64, |total, part| total.checked_add(part.size))
        .ok_or(PackageError::Malformed("part sizes overflow"))?;
    if content.len() as u64 != expected_size {
        return Err(PackageError::Malformed(
            "content size does not match the manifest",
        ));
    }

    let mut parts = Vec::with_capacity(manifest.parts.len());
    let mut offset = 0usize;
    for (index, entry) in manifest.parts.iter().enumerate() {
        let end = offset + entry.size as usize;
        let mut data = content[offset..end].to_vec();
        obfuscation::apply(index as u32, &mut data);
        if sha256(&data) != entry.sha256 {
            return Err(PackageError::PartMismatch(entry.name.clone()));
        }
        parts.push(PartData {
            name: entry.name.clone(),
            data,
        });
        offset = end;
    }

    Ok(VerifiedPackage {
        manifest,
        parts,
        sha256: sha256(package),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TEST_KEY_ID, test_signing_key};

    const RULE: &[u8] = b"rule Test_Threat { strings: $a = \"marker\" condition: $a }";

    fn published() -> Timestamp {
        Timestamp::parse("2026-11-23T10:00:00Z").unwrap()
    }

    fn parts() -> Vec<PartData> {
        vec![
            PartData {
                name: "rules/core.yar".to_owned(),
                data: RULE.to_vec(),
            },
            PartData {
                name: "hashes.txt".to_owned(),
                data: format!("{} Known.Malware\n", "ab".repeat(32)).into_bytes(),
            },
        ]
    }

    fn keys() -> Vec<TrustedKey> {
        vec![TrustedKey::of(&test_signing_key(), TEST_KEY_ID).unwrap()]
    }

    fn package() -> Vec<u8> {
        build_package(7, published(), TEST_KEY_ID, &test_signing_key(), &parts()).unwrap()
    }

    #[test]
    fn a_built_package_verifies_and_gives_back_its_parts() {
        let package = package();

        let verified = verify_package(&package, &keys()).unwrap();

        assert_eq!(verified.version(), 7);
        assert_eq!(verified.manifest.published_at, published());
        assert_eq!(verified.manifest.key_id, TEST_KEY_ID);
        assert_eq!(verified.parts, parts());
        assert_eq!(verified.hash_list(), &parts()[1].data[..]);
        assert_eq!(verified.parts_of(PartKind::Rules).count(), 1);
        assert_eq!(verified.sha256, sha256(&package));
    }

    #[test]
    fn rules_do_not_appear_in_clear() {
        let package = package();

        assert!(!package.windows(RULE.len()).any(|window| window == RULE));
        assert!(!package.windows(6).any(|window| window == b"marker"));
    }

    #[test]
    fn a_package_signed_with_another_key_is_refused() {
        let other = SigningKey::generate().unwrap();
        let package = build_package(7, published(), TEST_KEY_ID, &other, &parts()).unwrap();

        assert_eq!(
            verify_package(&package, &keys()),
            Err(PackageError::BadSignature)
        );
    }

    #[test]
    fn the_key_named_in_the_manifest_must_be_the_signer() {
        let second = SigningKey::generate().unwrap();
        let keys = vec![
            TrustedKey::of(&test_signing_key(), TEST_KEY_ID).unwrap(),
            TrustedKey::of(&second, "release-2").unwrap(),
        ];
        let package =
            build_package(7, published(), "release-2", &test_signing_key(), &parts()).unwrap();

        assert_eq!(
            verify_package(&package, &keys),
            Err(PackageError::BadSignature)
        );
    }

    /// Threat AM-10: no byte of a signed package can be changed unnoticed.
    #[test]
    fn any_changed_byte_is_detected() {
        let package = package();

        for position in 0..package.len() {
            let mut altered = package.clone();
            altered[position] ^= 0x01;

            assert!(
                verify_package(&altered, &keys()).is_err(),
                "byte {position} of {}",
                package.len()
            );
        }
    }

    #[test]
    fn a_truncated_or_extended_package_is_refused() {
        let package = package();
        let mut extended = package.clone();
        extended.push(0);

        assert!(verify_package(&extended, &keys()).is_err());
        for length in [0, 7, 8, 11, 12, 40, package.len() - 1] {
            assert!(
                verify_package(&package[..length], &keys()).is_err(),
                "{length}"
            );
        }
    }

    #[test]
    fn a_newer_format_is_reported_as_unsupported() {
        let mut package = package();
        package[7] = b'2';

        assert_eq!(
            verify_package(&package, &keys()),
            Err(PackageError::UnsupportedFormat)
        );
    }

    #[test]
    fn without_trusted_keys_nothing_is_accepted() {
        assert_eq!(
            verify_package(&package(), &[]),
            Err(PackageError::NoTrustedKeys)
        );
    }

    #[test]
    fn a_huge_declared_manifest_length_is_refused_without_reading_it() {
        let mut package = package();
        package[8..12].copy_from_slice(&u32::MAX.to_le_bytes());

        assert!(matches!(
            verify_package(&package, &keys()),
            Err(PackageError::Malformed(_))
        ));
    }

    #[test]
    fn invalid_packages_cannot_be_built() {
        let key = test_signing_key();
        let mut bad_name = parts();
        bad_name[0].name = "rules/../evil.yar".to_owned();

        assert_eq!(
            build_package(7, published(), TEST_KEY_ID, &key, &parts()[1..]),
            Err(PackageError::NoRules)
        );
        assert!(matches!(
            build_package(7, published(), TEST_KEY_ID, &key, &bad_name),
            Err(PackageError::InvalidPartName(_))
        ));
        assert!(build_package(0, published(), TEST_KEY_ID, &key, &parts()).is_err());
    }
}
