//! The signed description of a package.
//!
//! ```text
//! oxideguard-signatures 1
//! version 2026112301
//! published 2026-11-23T10:00:00Z
//! key release-1
//! part rules/core.yar 123456 <sha256>
//! part hashes.txt 789 <sha256>
//! ```
//!
//! Every line ends with `\n` and the lines come in exactly this order. There
//! is only one way to write a given manifest, so nothing can be added to a
//! signed one without breaking the signature.

use og_domain::{Sha256, Timestamp};

use crate::keys::is_valid_key_id;
use crate::package::PackageError;

const HEADER: &str = "oxideguard-signatures 1";

/// Highest version accepted: ten digits, enough for `YYYYMMDDNN`.
pub const MAX_VERSION: u64 = 9_999_999_999;

/// Most parts a package may have.
pub(crate) const MAX_PARTS: usize = 1_000;

/// What a part holds, which follows from its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartKind {
    /// `rules/<name>.yar`: YARA rule source.
    Rules,
    /// `hashes.txt`: list of known malware hashes.
    Hashes,
    /// `notices/<name>.txt` or `.md`: licence and attribution texts.
    Notice,
}

impl PartKind {
    /// The kind for a part name, or `None` if the name is not allowed.
    pub fn of(name: &str) -> Option<Self> {
        if name == "hashes.txt" {
            return Some(PartKind::Hashes);
        }
        let (folder, file) = name.split_once('/')?;
        let (stem, extension) = file.rsplit_once('.')?;
        let stem_ok = (1..=100).contains(&stem.len())
            && stem.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'-' | b'_' | b'.')
            })
            && !stem.starts_with('.');
        if !stem_ok {
            return None;
        }
        match (folder, extension) {
            ("rules", "yar") => Some(PartKind::Rules),
            ("notices", "txt" | "md") => Some(PartKind::Notice),
            _ => None,
        }
    }
}

/// One part as the manifest describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartEntry {
    pub name: String,
    pub size: u64,
    /// Hash of the clear content.
    pub sha256: Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub version: u64,
    pub published_at: Timestamp,
    /// Which trusted key signed it.
    pub key_id: String,
    pub parts: Vec<PartEntry>,
}

impl Manifest {
    /// Checks every rule a manifest must follow, both when building and when
    /// reading a package.
    pub(crate) fn validate(&self) -> Result<(), PackageError> {
        if !(1..=MAX_VERSION).contains(&self.version) {
            return Err(PackageError::Malformed("version out of range"));
        }
        if !is_valid_key_id(&self.key_id) {
            return Err(PackageError::Malformed("invalid key id"));
        }
        if self.parts.len() > MAX_PARTS {
            return Err(PackageError::Malformed("too many parts"));
        }
        for (index, part) in self.parts.iter().enumerate() {
            if PartKind::of(&part.name).is_none() {
                return Err(PackageError::InvalidPartName(part.name.clone()));
            }
            if self.parts[..index]
                .iter()
                .any(|other| other.name == part.name)
            {
                return Err(PackageError::InvalidPartName(part.name.clone()));
            }
        }
        if !self
            .parts
            .iter()
            .any(|part| PartKind::of(&part.name) == Some(PartKind::Rules))
        {
            return Err(PackageError::NoRules);
        }
        Ok(())
    }

    pub(crate) fn to_text(&self) -> String {
        let mut text = format!(
            "{HEADER}\nversion {}\npublished {}\nkey {}\n",
            self.version, self.published_at, self.key_id
        );
        for part in &self.parts {
            text.push_str(&format!(
                "part {} {} {}\n",
                part.name, part.size, part.sha256
            ));
        }
        text
    }

    pub(crate) fn parse(text: &str) -> Result<Self, PackageError> {
        let malformed = PackageError::Malformed;
        let body = text
            .strip_suffix('\n')
            .ok_or(malformed("the manifest must end with a line break"))?;
        let mut lines = body.split('\n');

        if lines.next() != Some(HEADER) {
            return Err(PackageError::UnsupportedFormat);
        }
        let version = field(lines.next(), "version")
            .and_then(number)
            .ok_or(malformed("invalid version line"))?;
        let published_at = field(lines.next(), "published")
            .and_then(Timestamp::parse)
            .ok_or(malformed("invalid published line"))?;
        let key_id = field(lines.next(), "key")
            .ok_or(malformed("invalid key line"))?
            .to_owned();

        let mut parts = Vec::new();
        for line in lines {
            if parts.len() == MAX_PARTS {
                return Err(malformed("too many parts"));
            }
            parts.push(part(line).ok_or(malformed("invalid part line"))?);
        }

        let manifest = Manifest {
            version,
            published_at,
            key_id,
            parts,
        };
        manifest.validate()?;
        // Only the canonical form is accepted: "published 2026-11-23" or a
        // hash in upper case would parse, but write back differently.
        if manifest.to_text() != text {
            return Err(malformed("the manifest is not in canonical form"));
        }
        Ok(manifest)
    }
}

/// The value of a `<name> <value>` line.
fn field<'a>(line: Option<&'a str>, name: &str) -> Option<&'a str> {
    line?.strip_prefix(name)?.strip_prefix(' ')
}

/// A decimal number without sign or leading zeros.
fn number(text: &str) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

fn part(line: &str) -> Option<PartEntry> {
    let mut fields = line.strip_prefix("part ")?.split(' ');
    let entry = PartEntry {
        name: fields.next()?.to_owned(),
        size: number(fields.next()?)?,
        sha256: Sha256::from_hex(fields.next()?)?,
    };
    fields.next().is_none().then_some(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Manifest {
        Manifest {
            version: 2_026_112_301,
            published_at: Timestamp::parse("2026-11-23T10:00:00Z").unwrap(),
            key_id: "release-1".to_owned(),
            parts: vec![
                PartEntry {
                    name: "rules/core.yar".to_owned(),
                    size: 123,
                    sha256: Sha256::from_bytes([0xab; 32]),
                },
                PartEntry {
                    name: "hashes.txt".to_owned(),
                    size: 0,
                    sha256: Sha256::from_bytes([0x01; 32]),
                },
            ],
        }
    }

    #[test]
    fn the_text_form_round_trips() {
        let text = sample().to_text();

        assert_eq!(
            text,
            format!(
                "oxideguard-signatures 1\nversion 2026112301\npublished 2026-11-23T10:00:00Z\n\
                 key release-1\npart rules/core.yar 123 {}\npart hashes.txt 0 {}\n",
                "ab".repeat(32),
                "01".repeat(32)
            )
        );
        assert_eq!(Manifest::parse(&text), Ok(sample()));
    }

    #[test]
    fn part_names_decide_the_kind() {
        assert_eq!(PartKind::of("rules/core.yar"), Some(PartKind::Rules));
        assert_eq!(
            PartKind::of("rules/yara-forge_core-1.2.yar"),
            Some(PartKind::Rules)
        );
        assert_eq!(PartKind::of("hashes.txt"), Some(PartKind::Hashes));
        assert_eq!(PartKind::of("notices/drl-1.1.md"), Some(PartKind::Notice));

        for name in [
            "core.yar",
            "rules/Core.yar",
            "rules/core.yara",
            "rules/../core.yar",
            "rules/sub/core.yar",
            r"rules\core.yar",
            "rules/.yar",
            "rules/.hidden.yar",
            "rules/a b.yar",
            "notices/readme.exe",
            "other/core.yar",
            "hashes.csv",
            "",
        ] {
            assert_eq!(PartKind::of(name), None, "{name}");
        }
    }

    #[test]
    fn variants_of_a_valid_manifest_are_rejected() {
        let valid = sample().to_text();
        let variants = [
            valid.trim_end().to_owned(),
            format!("{valid}\n"),
            valid.replace('\n', "\r\n"),
            valid.replace("version 2026112301", "version 02026112301"),
            valid.replace("version 2026112301", "version +2026112301"),
            valid.replace("T10:00:00Z", ""),
            valid.replace(&"ab".repeat(32), &"AB".repeat(32)),
            valid.replace("part hashes.txt 0", "part hashes.txt 00"),
            valid.replace("part hashes.txt", "part  hashes.txt"),
            valid.replace("key release-1", "key Release-1"),
            valid.replace("oxideguard-signatures 1", "oxideguard-signatures 2"),
            format!("{valid}extra line\n"),
            valid.replace("key release-1\n", ""),
        ];

        for text in variants {
            assert!(Manifest::parse(&text).is_err(), "{text}");
        }
    }

    #[test]
    fn rules_are_required_and_names_unique() {
        let mut without_rules = sample();
        without_rules.parts.remove(0);
        let mut duplicated = sample();
        duplicated.parts.push(duplicated.parts[0].clone());
        let mut version_zero = sample();
        version_zero.version = 0;
        let mut version_too_big = sample();
        version_too_big.version = MAX_VERSION + 1;

        assert_eq!(without_rules.validate(), Err(PackageError::NoRules));
        assert!(matches!(
            duplicated.validate(),
            Err(PackageError::InvalidPartName(_))
        ));
        assert!(version_zero.validate().is_err());
        assert!(version_too_big.validate().is_err());
    }
}
