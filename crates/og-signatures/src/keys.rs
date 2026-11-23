use std::error::Error;
use std::fmt;

use ed25519_dalek::VerifyingKey;
use sha2::Digest;

use crate::hex;

/// The key list compiled into the program. See the file for how to fill it.
const RELEASE_KEYS: &str = include_str!("../keys/release.txt");

/// Identifier of the test key in manifests.
pub const TEST_KEY_ID: &str = "test";

/// A key that signs packages.
pub struct SigningKey(ed25519_dalek::SigningKey);

impl SigningKey {
    /// A new random key.
    pub fn generate() -> Result<Self, KeyError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|error| KeyError(error.to_string()))?;
        Ok(Self::from_seed(seed))
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(&seed))
    }

    /// Reads a key saved with [`SigningKey::to_text`].
    pub fn from_text(text: &str) -> Result<Self, KeyError> {
        hex::decode::<32>(text.trim())
            .map(Self::from_seed)
            .ok_or_else(|| KeyError("a private key is 64 hexadecimal digits".to_owned()))
    }

    /// The private key as 64 hexadecimal digits, to be kept offline.
    pub fn to_text(&self) -> String {
        hex::encode(&self.0.to_bytes())
    }

    /// The public key as 64 hexadecimal digits.
    pub fn public_key_text(&self) -> String {
        hex::encode(self.0.verifying_key().as_bytes())
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer;
        self.0.sign(message).to_bytes()
    }
}

/// A public key whose signatures are accepted.
#[derive(Clone, PartialEq, Eq)]
pub struct TrustedKey {
    pub id: String,
    pub(crate) key: VerifyingKey,
}

impl TrustedKey {
    pub fn new(id: &str, public_key_text: &str) -> Result<Self, KeyError> {
        if !is_valid_key_id(id) {
            return Err(KeyError(format!(
                "invalid key id {id:?}: 1 to 32 lowercase letters, digits or hyphens"
            )));
        }
        let bytes = hex::decode::<32>(public_key_text)
            .ok_or_else(|| KeyError("a public key is 64 hexadecimal digits".to_owned()))?;
        let key = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| KeyError("not a valid Ed25519 public key".to_owned()))?;
        // A weak key (of small order) would accept forged signatures.
        if key.is_weak() {
            return Err(KeyError("weak Ed25519 public key".to_owned()));
        }
        Ok(Self {
            id: id.to_owned(),
            key,
        })
    }

    pub fn of(signing_key: &SigningKey, id: &str) -> Result<Self, KeyError> {
        Self::new(id, &signing_key.public_key_text())
    }
}

impl fmt::Debug for TrustedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TrustedKey({} {})",
            self.id,
            hex::encode(self.key.as_bytes())
        )
    }
}

/// A key could not be read or created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError(pub String);

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for KeyError {}

pub(crate) fn is_valid_key_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Parses a key list: one `<id> <public key>` per line; empty lines and lines
/// starting with `#` are ignored.
pub fn parse_key_list(text: &str) -> Result<Vec<TrustedKey>, KeyError> {
    let mut keys: Vec<TrustedKey> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(id), Some(key), None) = (fields.next(), fields.next(), fields.next()) else {
            return Err(KeyError(format!(
                "line {}: expected <id> <public key>",
                number + 1
            )));
        };
        let key = TrustedKey::new(id, key)
            .map_err(|error| KeyError(format!("line {}: {error}", number + 1)))?;
        if keys.iter().any(|existing| existing.id == key.id) {
            return Err(KeyError(format!("line {}: duplicate id {id}", number + 1)));
        }
        keys.push(key);
    }
    Ok(keys)
}

/// The keys this program trusts: the release keys and, in debug builds
/// only, the test key.
///
/// # Panics
///
/// If the compiled-in key list is malformed. A test checks it, so a
/// malformed list never gets past CI.
pub fn trusted_keys() -> Vec<TrustedKey> {
    let mut keys = parse_key_list(RELEASE_KEYS).expect("keys/release.txt is well formed");
    if cfg!(debug_assertions) {
        keys.push(TrustedKey::of(&test_signing_key(), TEST_KEY_ID).expect("the test key is valid"));
    }
    keys
}

/// A fixed key for tests. Its private part is derived from a public text, so
/// anyone can sign with it: only debug builds trust it.
pub fn test_signing_key() -> SigningKey {
    let seed = sha2::Sha256::digest(b"OxideGuard public test key: never trust it in a release");
    SigningKey::from_seed(seed.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_compiled_in_key_list_is_well_formed() {
        let release = parse_key_list(RELEASE_KEYS).unwrap();

        assert!(release.iter().all(|key| key.id != TEST_KEY_ID));
    }

    #[test]
    fn debug_builds_trust_the_test_key() {
        // Tests run in debug builds.
        assert!(trusted_keys().iter().any(|key| key.id == TEST_KEY_ID));
    }

    #[test]
    fn a_private_key_round_trips_as_text() {
        let key = SigningKey::generate().unwrap();

        let read = SigningKey::from_text(&format!("  {}\n", key.to_text())).unwrap();

        assert_eq!(read.public_key_text(), key.public_key_text());
        assert_eq!(key.to_text().len(), 64);
    }

    #[test]
    fn key_lists_are_parsed_and_checked() {
        let a = SigningKey::generate().unwrap().public_key_text();
        let b = SigningKey::generate().unwrap().public_key_text();

        let keys =
            parse_key_list(&format!("# comment\n\nrelease-1 {a}\n  release-2 {b}  \n")).unwrap();

        assert_eq!(keys.len(), 2);
        assert_eq!(keys[1].id, "release-2");

        for bad in [
            format!("release-1 {a}\nrelease-1 {b}"),
            format!("Release {a}"),
            "release-1".to_owned(),
            format!("release-1 {a} extra"),
            "release-1 1234".to_owned(),
            // All zeros is a point of small order: a weak key.
            format!("release-1 {}", "00".repeat(32)),
        ] {
            assert!(parse_key_list(&bad).is_err(), "{bad}");
        }
    }
}
