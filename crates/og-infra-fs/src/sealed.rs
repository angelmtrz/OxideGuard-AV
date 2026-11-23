//! Encrypted and authenticated files, used for the quarantine vault and for
//! the compiled rules.
//!
//! The content is encrypted with XChaCha20-Poly1305 in chunks, so a large
//! file never has to be in memory whole. Layout:
//!
//! ```text
//! mark                 4 bytes, says what the file holds
//! format version       1 byte
//! nonce prefix         19 random bytes
//! chunks               up to 64 KB each, plus a 16-byte tag
//! ```
//!
//! The nonce of each chunk is the prefix, the chunk number and a flag for the
//! last chunk, so chunks cannot be reordered and the file cannot be cut short
//! at a chunk boundary. The header and a caller-given context are
//! authenticated with every chunk: a file sealed for one purpose cannot be
//! passed off as another.

use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

use chacha20poly1305::{AeadInOut, Key, KeyInit, XChaCha20Poly1305, XNonce};
use og_domain::Sha256;
use sha2::Digest;

const VERSION: u8 = 1;
const MARK_SIZE: usize = 4;
const NONCE_PREFIX_SIZE: usize = 19;
pub(crate) const HEADER_SIZE: usize = MARK_SIZE + 1 + NONCE_PREFIX_SIZE;
pub(crate) const CHUNK_SIZE: usize = 64 * 1024;
pub(crate) const TAG_SIZE: usize = 16;
const KEY_SIZE: usize = 32;

/// A sealed file could not be opened.
#[derive(Debug)]
pub enum SealError {
    /// It is damaged, was sealed with another key or for another purpose.
    Corrupt,
    Io(io::Error),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::Corrupt => f.write_str("the sealed file is damaged or not valid here"),
            SealError::Io(error) => error.fmt(f),
        }
    }
}

impl Error for SealError {}

impl From<io::Error> for SealError {
    fn from(error: io::Error) -> Self {
        SealError::Io(error)
    }
}

/// What a key file holds when it exists.
pub enum KeyFile {
    /// Fail if the file is not a valid key: replacing it would lose data.
    MustBeValid,
    /// Replace an invalid key with a new one: what it sealed can be rebuilt.
    ReplaceIfInvalid,
}

/// The key that seals and opens files.
pub struct SealingKey {
    cipher: XChaCha20Poly1305,
}

impl SealingKey {
    pub fn from_bytes(key: [u8; KEY_SIZE]) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new(&Key::from(key)),
        }
    }

    /// Reads the key in `path`, or creates it with random content if the
    /// file does not exist.
    pub fn load_or_create(path: &Path, existing: KeyFile) -> io::Result<Self> {
        match File::options().write(true).create_new(true).open(path) {
            Ok(file) => Self::create(file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                match fs::read(path)?.try_into() {
                    Ok(key) => Ok(Self::from_bytes(key)),
                    Err(_) => match existing {
                        KeyFile::MustBeValid => Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{} is not a valid key", path.display()),
                        )),
                        KeyFile::ReplaceIfInvalid => {
                            fs::remove_file(path)?;
                            Self::create(File::create_new(path)?)
                        }
                    },
                }
            }
            Err(error) => Err(error),
        }
    }

    fn create(mut file: File) -> io::Result<Self> {
        let mut key = [0u8; KEY_SIZE];
        getrandom::fill(&mut key).map_err(io::Error::other)?;
        file.write_all(&key)?;
        file.sync_all()?;
        Ok(Self::from_bytes(key))
    }

    /// Writes the sealed form of `source` to `out`. Returns the hash and the
    /// size of the content read.
    pub fn seal(
        &self,
        mark: &[u8; MARK_SIZE],
        context: &[u8],
        source: &mut dyn Read,
        out: &mut dyn Write,
    ) -> io::Result<(Sha256, u64)> {
        let mut header = [0u8; HEADER_SIZE];
        header[..MARK_SIZE].copy_from_slice(mark);
        header[MARK_SIZE] = VERSION;
        let mut prefix = [0u8; NONCE_PREFIX_SIZE];
        getrandom::fill(&mut prefix).map_err(io::Error::other)?;
        header[MARK_SIZE + 1..].copy_from_slice(&prefix);
        out.write_all(&header)?;
        let associated = associated_data(&header, context);

        let mut hasher = sha2::Sha256::new();
        let mut size = 0u64;
        let mut index = 0u32;
        let mut current = Vec::with_capacity(CHUNK_SIZE + TAG_SIZE);
        let mut next = Vec::with_capacity(CHUNK_SIZE + TAG_SIZE);

        fill(source, &mut current, CHUNK_SIZE)?;
        loop {
            // Reading one chunk ahead tells whether the current one is the
            // last.
            if current.len() == CHUNK_SIZE {
                fill(source, &mut next, CHUNK_SIZE)?;
            } else {
                next.clear();
            }
            let last = next.is_empty();

            hasher.update(&current);
            size += current.len() as u64;
            self.cipher
                .encrypt_in_place(&nonce(&prefix, index, last), &associated, &mut current)
                .map_err(|_| too_long())?;
            out.write_all(&current)?;

            if last {
                break;
            }
            std::mem::swap(&mut current, &mut next);
            index = index.checked_add(1).ok_or_else(too_long)?;
        }

        Ok((Sha256::from_bytes(hasher.finalize().into()), size))
    }

    /// Writes the original content of a sealed `source` to `out`. Returns
    /// the hash and the size of the content written.
    ///
    /// Content is written as each chunk is verified. On an error, whatever
    /// was written before must be thrown away.
    pub fn open(
        &self,
        mark: &[u8; MARK_SIZE],
        context: &[u8],
        source: &mut dyn Read,
        out: &mut dyn Write,
    ) -> Result<(Sha256, u64), SealError> {
        let mut header = Vec::with_capacity(HEADER_SIZE);
        fill(source, &mut header, HEADER_SIZE)?;
        if header.len() != HEADER_SIZE
            || header[..MARK_SIZE] != mark[..]
            || header[MARK_SIZE] != VERSION
        {
            return Err(SealError::Corrupt);
        }
        let mut prefix = [0u8; NONCE_PREFIX_SIZE];
        prefix.copy_from_slice(&header[MARK_SIZE + 1..]);
        let associated = associated_data(&header, context);

        const SEALED_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_SIZE;
        let mut hasher = sha2::Sha256::new();
        let mut size = 0u64;
        let mut index = 0u32;
        let mut current = Vec::with_capacity(SEALED_CHUNK_SIZE);
        let mut next = Vec::with_capacity(SEALED_CHUNK_SIZE);

        fill(source, &mut current, SEALED_CHUNK_SIZE)?;
        loop {
            if current.len() == SEALED_CHUNK_SIZE {
                fill(source, &mut next, SEALED_CHUNK_SIZE)?;
            } else {
                next.clear();
            }
            let last = next.is_empty();

            self.cipher
                .decrypt_in_place(&nonce(&prefix, index, last), &associated, &mut current)
                .map_err(|_| SealError::Corrupt)?;
            hasher.update(&current);
            size += current.len() as u64;
            out.write_all(&current)?;

            if last {
                break;
            }
            std::mem::swap(&mut current, &mut next);
            index = index.checked_add(1).ok_or(SealError::Corrupt)?;
        }

        Ok((Sha256::from_bytes(hasher.finalize().into()), size))
    }
}

/// The header followed by the context, with its length so that no two
/// different contexts give the same bytes.
fn associated_data(header: &[u8], context: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(header.len() + 8 + context.len());
    data.extend_from_slice(header);
    data.extend_from_slice(&(context.len() as u64).to_le_bytes());
    data.extend_from_slice(context);
    data
}

fn nonce(prefix: &[u8; NONCE_PREFIX_SIZE], index: u32, last: bool) -> XNonce {
    let mut nonce = [0u8; 24];
    nonce[..NONCE_PREFIX_SIZE].copy_from_slice(prefix);
    nonce[NONCE_PREFIX_SIZE..23].copy_from_slice(&index.to_be_bytes());
    nonce[23] = u8::from(last);
    XNonce::from(nonce)
}

/// Replaces the content of `buffer` with up to `size` bytes from `source`.
/// Fewer bytes mean the source ended.
fn fill(source: &mut dyn Read, buffer: &mut Vec<u8>, size: usize) -> io::Result<()> {
    buffer.clear();
    source.take(size as u64).read_to_end(buffer)?;
    Ok(())
}

fn too_long() -> io::Error {
    io::Error::other("content too long for the sealed format")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;

    const MARK: &[u8; 4] = b"TEST";

    fn key(byte: u8) -> SealingKey {
        SealingKey::from_bytes([byte; KEY_SIZE])
    }

    fn sealed(content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        key(1)
            .seal(MARK, b"context", &mut &content[..], &mut out)
            .unwrap();
        out
    }

    fn opened(stored: &[u8]) -> Result<Vec<u8>, SealError> {
        let mut out = Vec::new();
        key(1).open(MARK, b"context", &mut &stored[..], &mut out)?;
        Ok(out)
    }

    fn is_corrupt(result: Result<Vec<u8>, SealError>) -> bool {
        matches!(result, Err(SealError::Corrupt))
    }

    /// Content that does not repeat with the chunk size.
    fn pattern(size: usize) -> Vec<u8> {
        (0..size).map(|i| (i % 251) as u8).collect()
    }

    fn sha(content: &[u8]) -> Sha256 {
        Sha256::from_bytes(sha2::Sha256::digest(content).into())
    }

    #[test]
    fn content_of_any_size_round_trips() {
        let sizes = [
            0,
            1,
            CHUNK_SIZE - 1,
            CHUNK_SIZE,
            CHUNK_SIZE + 1,
            3 * CHUNK_SIZE,
            3 * CHUNK_SIZE + 77,
        ];

        for size in sizes {
            let content = pattern(size);
            let mut stored = Vec::new();

            let (sha256, read) = key(1)
                .seal(MARK, b"context", &mut &content[..], &mut stored)
                .unwrap();

            let chunks = size.div_ceil(CHUNK_SIZE).max(1);
            assert_eq!(
                stored.len(),
                HEADER_SIZE + size + chunks * TAG_SIZE,
                "{size}"
            );
            assert_eq!(sha256, sha(&content), "{size}");
            assert_eq!(read, size as u64);
            assert_eq!(opened(&stored).unwrap(), content, "{size}");
        }
    }

    #[test]
    fn the_stored_form_does_not_show_the_content() {
        let content = b"rule Evil { strings: $a = \"evil marker\" condition: $a }";

        let stored = sealed(content);

        assert!(stored.starts_with(MARK));
        assert!(
            !stored
                .windows(8)
                .any(|window| content.windows(8).any(|w| w == window))
        );
    }

    #[test]
    fn the_same_content_is_stored_differently_each_time() {
        assert_ne!(sealed(b"same"), sealed(b"same"));
    }

    #[test]
    fn any_altered_byte_is_detected() {
        let stored = sealed(&pattern(CHUNK_SIZE + 500));
        let positions = [
            0,                            // the mark
            MARK_SIZE,                    // the version
            MARK_SIZE + 3,                // the nonce
            HEADER_SIZE,                  // first chunk
            HEADER_SIZE + CHUNK_SIZE + 3, // tag of the first chunk
            stored.len() - TAG_SIZE - 1,  // last chunk
            stored.len() - 1,             // tag of the last chunk
        ];

        for position in positions {
            let mut altered = stored.clone();
            altered[position] ^= 0x01;

            assert!(is_corrupt(opened(&altered)), "{position}");
        }
    }

    #[test]
    fn a_shortened_or_lengthened_file_is_detected() {
        let stored = sealed(&pattern(2 * CHUNK_SIZE + 500));
        let first_chunk_end = HEADER_SIZE + CHUNK_SIZE + TAG_SIZE;
        let second_chunk_end = first_chunk_end + CHUNK_SIZE + TAG_SIZE;

        let mut lengthened = stored.clone();
        lengthened.extend_from_slice(&[0; 40]);
        let cases = [
            &stored[..0],
            &stored[..HEADER_SIZE - 1],
            &stored[..HEADER_SIZE],
            // Cut exactly between chunks: every remaining chunk is intact.
            &stored[..first_chunk_end],
            &stored[..second_chunk_end],
            &stored[..stored.len() - 1],
            &lengthened[..],
        ];

        for case in cases {
            assert!(is_corrupt(opened(case)), "{}", case.len());
        }
    }

    #[test]
    fn chunks_cannot_be_swapped() {
        let stored = sealed(&pattern(3 * CHUNK_SIZE));
        let chunk = CHUNK_SIZE + TAG_SIZE;
        let mut swapped = stored.clone();
        let (first, second) = swapped[HEADER_SIZE..].split_at_mut(chunk);
        first.swap_with_slice(&mut second[..chunk]);

        assert!(is_corrupt(opened(&swapped)));
    }

    #[test]
    fn another_key_mark_or_context_cannot_open_it() {
        let stored = sealed(b"content");

        let other_key = key(2).open(MARK, b"context", &mut &stored[..], &mut Vec::new());
        let other_mark = key(1).open(b"ELSE", b"context", &mut &stored[..], &mut Vec::new());
        let other_context = key(1).open(MARK, b"contexT", &mut &stored[..], &mut Vec::new());

        assert!(matches!(other_key, Err(SealError::Corrupt)));
        assert!(matches!(other_mark, Err(SealError::Corrupt)));
        assert!(matches!(other_context, Err(SealError::Corrupt)));
    }

    #[test]
    fn a_key_is_created_once_and_read_back() {
        let dir = TestDir::new();
        let path = dir.path().join("test.key");
        let stored = {
            let key = SealingKey::load_or_create(&path, KeyFile::MustBeValid).unwrap();
            let mut out = Vec::new();
            key.seal(MARK, b"", &mut &b"data"[..], &mut out).unwrap();
            out
        };

        let key = SealingKey::load_or_create(&path, KeyFile::MustBeValid).unwrap();

        let mut content = Vec::new();
        key.open(MARK, b"", &mut &stored[..], &mut content).unwrap();
        assert_eq!(content, b"data");
    }

    #[test]
    fn an_invalid_key_is_kept_or_replaced_as_asked() {
        let dir = TestDir::new();
        let path = dir.write("bad.key", b"too short");

        let kept = SealingKey::load_or_create(&path, KeyFile::MustBeValid);
        assert!(kept.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"too short");

        let replaced = SealingKey::load_or_create(&path, KeyFile::ReplaceIfInvalid);
        assert!(replaced.is_ok());
        assert_eq!(fs::read(&path).unwrap().len(), KEY_SIZE);
    }
}
