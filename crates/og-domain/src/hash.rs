use std::fmt;

/// SHA-256 digest of a file's content.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256([u8; 32]);

impl Sha256 {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parses 64 hexadecimal digits, in either case.
    pub fn from_hex(text: &str) -> Option<Self> {
        let text = text.as_bytes();
        if text.len() != 64 {
            return None;
        }

        let mut bytes = [0u8; 32];
        let (pairs, _) = text.as_chunks::<2>();
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            *byte = (hex_value(*high)? << 4) | hex_value(*low)?;
        }
        Some(Self(bytes))
    }
}

fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// Lowercase hexadecimal.
impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256({self})")
    }
}

/// Port for the list of hashes of known malware (RF-04).
pub trait HashBlocklist: Send + Sync {
    /// Returns the threat name if the hash belongs to known malware.
    fn lookup(&self, hash: &Sha256) -> Option<String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn hex_round_trips() {
        let hash = Sha256::from_hex(ABC).unwrap();

        assert_eq!(hash.to_string(), ABC);
        assert_eq!(hash.as_bytes()[0], 0xba);
        assert_eq!(hash.as_bytes()[31], 0xad);
    }

    #[test]
    fn uppercase_hex_is_accepted_and_normalized() {
        let hash = Sha256::from_hex(&ABC.to_uppercase()).unwrap();

        assert_eq!(hash.to_string(), ABC);
    }

    #[test]
    fn wrong_length_or_digits_are_rejected() {
        assert_eq!(Sha256::from_hex(""), None);
        assert_eq!(Sha256::from_hex(&ABC[..62]), None);
        assert_eq!(Sha256::from_hex(&format!("{ABC}00")), None);
        assert_eq!(Sha256::from_hex(&ABC.replace('b', "g")), None);
    }
}
