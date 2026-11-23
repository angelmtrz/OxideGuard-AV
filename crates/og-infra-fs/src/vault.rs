use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::{AeadInOut, Key, KeyInit, XChaCha20Poly1305, XNonce};
use og_domain::{IsolatedFile, QuarantineVault, Sha256, VaultError};
use sha2::Digest;

/// Start of every file in the vault: a mark and the format version.
const MAGIC: [u8; 5] = *b"OGQV\x01";
/// Random bytes that follow the mark. With a chunk counter and a flag for
/// the last chunk they form the 24-byte nonce of each chunk.
const NONCE_PREFIX_SIZE: usize = 19;
const HEADER_SIZE: usize = MAGIC.len() + NONCE_PREFIX_SIZE;
/// The content is encrypted in pieces of this size, so a large file never
/// has to be in memory whole.
const CHUNK_SIZE: usize = 64 * 1024;
/// Authentication tag added to each chunk.
const TAG_SIZE: usize = 16;
const KEY_SIZE: usize = 32;
const KEY_FILE: &str = "vault.key";

/// The quarantine vault: a folder of encrypted files (RF-05).
///
/// Each file is encrypted and authenticated with XChaCha20-Poly1305 under a
/// key created the first time the vault is opened. The aim is that a
/// quarantined file cannot run and is not recognized by other security
/// products, and that a damaged copy is noticed; it is not to keep the
/// content secret from an administrator, who can read the key.
///
/// Nothing but the content is stored here. The original path and the rest
/// of the record live in the database.
pub struct FsQuarantineVault {
    dir: PathBuf,
    cipher: XChaCha20Poly1305,
}

impl FsQuarantineVault {
    /// Opens the vault in `dir`, creating the folder and the key if they do
    /// not exist.
    ///
    /// An existing key that cannot be used is an error and is left alone:
    /// replacing it would make every file in the vault unrecoverable.
    pub fn open(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let key = load_or_create_key(&dir.join(KEY_FILE))?;
        Ok(Self {
            dir: dir.to_owned(),
            cipher: XChaCha20Poly1305::new(&Key::from(key)),
        })
    }

    /// Path of the copy with that name, or `None` if it is not a name this
    /// vault gives. Names come from the database, so they are checked: a
    /// forged one could otherwise point outside the folder.
    fn path_of(&self, vault_name: &str) -> Option<PathBuf> {
        let well_formed = vault_name.len() == 32
            && vault_name
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        well_formed.then(|| self.dir.join(vault_name))
    }

    /// Encrypts the open file into a new copy and checks the copy.
    fn copy_in(&self, source: &File, expected: &Sha256, copy: &Path) -> Result<u64, VaultError> {
        let mut out = File::options()
            .write(true)
            .create_new(true)
            .open(copy)
            .map_err(io_error)?;
        let mut source = source;
        let (sha256, size) = encrypt(&self.cipher, &mut source, &mut out).map_err(io_error)?;
        if sha256 != *expected {
            return Err(VaultError::Changed);
        }
        // On disk before the original is touched.
        out.sync_all().map_err(io_error)?;
        drop(out);

        // Read back from the disk: the original is deleted only if what was
        // stored really gives the same content again.
        let mut stored = File::open(copy).map_err(io_error)?;
        let (stored_sha256, _) = decrypt(&self.cipher, &mut stored, &mut io::sink())?;
        if stored_sha256 != *expected {
            return Err(VaultError::Corrupt);
        }
        Ok(size)
    }
}

impl QuarantineVault for FsQuarantineVault {
    fn isolate(&self, path: &Path, expected: &Sha256) -> Result<Box<dyn IsolatedFile>, VaultError> {
        let source = open_for_isolation(path).map_err(io_error)?;
        // Checked on the open handle, not on the path, so the file cannot be
        // swapped for a link between the check and the copy.
        let metadata = source.metadata().map_err(io_error)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(VaultError::NotRegularFile);
        }

        let mut name_bytes = [0u8; 16];
        getrandom::fill(&mut name_bytes).map_err(random_error)?;
        let vault_name: String = name_bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let copy = self.dir.join(&vault_name);

        match self.copy_in(&source, expected, &copy) {
            Ok(size) => Ok(Box::new(FsIsolatedFile {
                source,
                copy,
                vault_name,
                size,
                keep_copy: false,
            })),
            Err(error) => {
                let _ = fs::remove_file(&copy);
                Err(error)
            }
        }
    }

    fn delete(&self, vault_name: &str) -> Result<(), VaultError> {
        let path = self.path_of(vault_name).ok_or(VaultError::NotFound)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(VaultError::NotFound),
            Err(error) => Err(io_error(error)),
        }
    }
}

struct FsIsolatedFile {
    /// The original, held open so that it cannot be modified or replaced
    /// between the copy and the deletion.
    source: File,
    copy: PathBuf,
    vault_name: String,
    size: u64,
    keep_copy: bool,
}

impl IsolatedFile for FsIsolatedFile {
    fn vault_name(&self) -> &str {
        &self.vault_name
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn remove_original(mut self: Box<Self>) -> Result<(), VaultError> {
        // Deleted through the handle that was copied, never through the
        // path: the path may lead somewhere else by now (threat AM-05).
        og_infra_windows::delete_on_close(&self.source).map_err(io_error)?;
        self.keep_copy = true;
        Ok(())
        // Closing `source` here is what deletes the original.
    }

    fn discard(self: Box<Self>) {}
}

impl Drop for FsIsolatedFile {
    fn drop(&mut self) {
        // A copy whose original was not removed must not stay behind.
        if !self.keep_copy {
            let _ = fs::remove_file(&self.copy);
        }
    }
}

fn io_error(error: io::Error) -> VaultError {
    VaultError::Io(error.to_string())
}

fn random_error(error: getrandom::Error) -> VaultError {
    VaultError::Io(format!("no random numbers available: {error}"))
}

fn load_or_create_key(path: &Path) -> io::Result<[u8; KEY_SIZE]> {
    match File::options().write(true).create_new(true).open(path) {
        Ok(mut file) => {
            let mut key = [0u8; KEY_SIZE];
            getrandom::fill(&mut key).map_err(io::Error::other)?;
            file.write_all(&key)?;
            file.sync_all()?;
            Ok(key)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            fs::read(path)?.try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} is not a valid vault key", path.display()),
                )
            })
        }
        Err(error) => Err(error),
    }
}

/// Opens the file to quarantine without following a link, with the right to
/// delete it, and so that nobody else can write to it or delete it meanwhile.
#[cfg(windows)]
fn open_for_isolation(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;

    const DELETE: u32 = 0x0001_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    // Opens the link itself instead of its target.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    File::options()
        .access_mode(GENERIC_READ | DELETE)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(not(windows))]
fn open_for_isolation(path: &Path) -> io::Result<File> {
    // OxideGuard targets Windows. Elsewhere (development only) the link check
    // is done on the path before opening.
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(io::Error::other("symbolic links are not followed"));
    }
    File::open(path)
}

/// Nonce of one chunk. The counter makes chunks impossible to reorder, and
/// the flag makes it impossible to cut the file short at a chunk boundary.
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
    io::Error::other("content too long for the vault format")
}

/// Writes the encrypted form of `source` to `out`. Returns the hash and the
/// size of the content read.
fn encrypt(
    cipher: &XChaCha20Poly1305,
    source: &mut dyn Read,
    out: &mut dyn Write,
) -> io::Result<(Sha256, u64)> {
    let mut header = [0u8; HEADER_SIZE];
    header[..MAGIC.len()].copy_from_slice(&MAGIC);
    let mut prefix = [0u8; NONCE_PREFIX_SIZE];
    getrandom::fill(&mut prefix).map_err(io::Error::other)?;
    header[MAGIC.len()..].copy_from_slice(&prefix);
    out.write_all(&header)?;

    let mut hasher = sha2::Sha256::new();
    let mut size = 0u64;
    let mut index = 0u32;
    let mut current = Vec::with_capacity(CHUNK_SIZE + TAG_SIZE);
    let mut next = Vec::with_capacity(CHUNK_SIZE + TAG_SIZE);

    fill(source, &mut current, CHUNK_SIZE)?;
    loop {
        // Reading one chunk ahead tells whether the current one is the last.
        if current.len() == CHUNK_SIZE {
            fill(source, &mut next, CHUNK_SIZE)?;
        } else {
            next.clear();
        }
        let last = next.is_empty();

        hasher.update(&current);
        size += current.len() as u64;
        // The header is authenticated with every chunk, so it cannot be
        // altered either.
        cipher
            .encrypt_in_place(&nonce(&prefix, index, last), &header, &mut current)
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

/// Writes the original content of an encrypted `source` to `out`. Returns
/// the hash and the size of the content written.
///
/// Content is written as each chunk is verified. On `Corrupt`, whatever was
/// written before must be thrown away.
fn decrypt(
    cipher: &XChaCha20Poly1305,
    source: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<(Sha256, u64), VaultError> {
    let mut header = Vec::with_capacity(HEADER_SIZE);
    fill(source, &mut header, HEADER_SIZE).map_err(io_error)?;
    if header.len() != HEADER_SIZE || header[..MAGIC.len()] != MAGIC {
        return Err(VaultError::Corrupt);
    }
    let mut prefix = [0u8; NONCE_PREFIX_SIZE];
    prefix.copy_from_slice(&header[MAGIC.len()..]);

    const ENCRYPTED_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_SIZE;
    let mut hasher = sha2::Sha256::new();
    let mut size = 0u64;
    let mut index = 0u32;
    let mut current = Vec::with_capacity(ENCRYPTED_CHUNK_SIZE);
    let mut next = Vec::with_capacity(ENCRYPTED_CHUNK_SIZE);

    fill(source, &mut current, ENCRYPTED_CHUNK_SIZE).map_err(io_error)?;
    loop {
        if current.len() == ENCRYPTED_CHUNK_SIZE {
            fill(source, &mut next, ENCRYPTED_CHUNK_SIZE).map_err(io_error)?;
        } else {
            next.clear();
        }
        let last = next.is_empty();

        cipher
            .decrypt_in_place(&nonce(&prefix, index, last), &header, &mut current)
            .map_err(|_| VaultError::Corrupt)?;
        hasher.update(&current);
        size += current.len() as u64;
        out.write_all(&current).map_err(io_error)?;

        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        index = index.checked_add(1).ok_or(VaultError::Corrupt)?;
    }

    Ok((Sha256::from_bytes(hasher.finalize().into()), size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;

    /// The standard antivirus test file, split so that this source file is
    /// not itself detected.
    fn eicar() -> Vec<u8> {
        let mut content = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR".to_vec();
        content.extend_from_slice(b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        content
    }

    /// Stand-in for a malicious program in tests that write it to disk.
    /// EICAR cannot be used there: the resident antivirus blocks reading it
    /// back (os error 225).
    fn fake_program() -> Vec<u8> {
        let mut content = b"MZ\x90\x00 fake program used by the quarantine tests ".to_vec();
        content.extend(pattern(300));
        content
    }

    fn sha(content: &[u8]) -> Sha256 {
        Sha256::from_bytes(sha2::Sha256::digest(content).into())
    }

    fn cipher(key: u8) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&Key::from([key; KEY_SIZE]))
    }

    fn encrypted(content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encrypt(&cipher(1), &mut &content[..], &mut out).unwrap();
        out
    }

    fn decrypted(stored: &[u8]) -> Result<Vec<u8>, VaultError> {
        let mut out = Vec::new();
        decrypt(&cipher(1), &mut &stored[..], &mut out)?;
        Ok(out)
    }

    /// Content that does not repeat with the chunk size.
    fn pattern(size: usize) -> Vec<u8> {
        (0..size).map(|i| (i % 251) as u8).collect()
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

            let (sha256, read) = encrypt(&cipher(1), &mut &content[..], &mut stored).unwrap();

            let chunks = size.div_ceil(CHUNK_SIZE).max(1);
            assert_eq!(
                stored.len(),
                HEADER_SIZE + size + chunks * TAG_SIZE,
                "{size}"
            );
            assert_eq!(sha256, sha(&content), "{size}");
            assert_eq!(read, size as u64);
            assert_eq!(decrypted(&stored).as_deref(), Ok(&content[..]), "{size}");
        }
    }

    #[test]
    fn the_stored_form_does_not_show_the_content() {
        let content = eicar();

        let stored = encrypted(&content);

        assert!(stored.starts_with(b"OGQV"));
        assert!(
            !stored
                .windows(8)
                .any(|window| content.windows(8).any(|w| w == window))
        );
    }

    #[test]
    fn the_same_content_is_stored_differently_each_time() {
        let content = eicar();

        assert_ne!(encrypted(&content), encrypted(&content));
    }

    #[test]
    fn any_altered_byte_is_detected() {
        let stored = encrypted(&pattern(CHUNK_SIZE + 500));
        let positions = [
            0,                            // the mark
            MAGIC.len() - 1,              // the version
            MAGIC.len() + 3,              // the nonce
            HEADER_SIZE,                  // first chunk
            HEADER_SIZE + CHUNK_SIZE + 3, // tag of the first chunk
            stored.len() - TAG_SIZE - 1,  // last chunk
            stored.len() - 1,             // tag of the last chunk
        ];

        for position in positions {
            let mut altered = stored.clone();
            altered[position] ^= 0x01;

            assert_eq!(decrypted(&altered), Err(VaultError::Corrupt), "{position}");
        }
    }

    #[test]
    fn a_shortened_or_lengthened_copy_is_detected() {
        let stored = encrypted(&pattern(2 * CHUNK_SIZE + 500));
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
            assert_eq!(decrypted(case), Err(VaultError::Corrupt), "{}", case.len());
        }
    }

    #[test]
    fn chunks_cannot_be_swapped() {
        let stored = encrypted(&pattern(3 * CHUNK_SIZE));
        let chunk = CHUNK_SIZE + TAG_SIZE;
        let mut swapped = stored.clone();
        let (first, second) = swapped[HEADER_SIZE..].split_at_mut(chunk);
        first.swap_with_slice(&mut second[..chunk]);

        assert_eq!(decrypted(&swapped), Err(VaultError::Corrupt));
    }

    #[test]
    fn another_key_cannot_read_the_copy() {
        let stored = encrypted(&eicar());

        let result = decrypt(&cipher(2), &mut &stored[..], &mut Vec::new());

        assert_eq!(result, Err(VaultError::Corrupt));
    }

    fn vault(dir: &TestDir) -> FsQuarantineVault {
        FsQuarantineVault::open(&dir.path().join("quarantine")).unwrap()
    }

    /// Names of the files in the vault, without the key.
    fn copies(dir: &TestDir) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir.path().join("quarantine"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != KEY_FILE)
            .collect();
        names.sort();
        names
    }

    fn read_copy(vault: &FsQuarantineVault, name: &str) -> Result<Vec<u8>, VaultError> {
        let mut stored = File::open(vault.path_of(name).unwrap()).unwrap();
        let mut out = Vec::new();
        decrypt(&vault.cipher, &mut stored, &mut out)?;
        Ok(out)
    }

    #[test]
    fn isolating_makes_a_verified_copy_and_leaves_the_original() {
        let dir = TestDir::new();
        let content = fake_program();
        let path = dir.write("downloads/evil.exe", &content);
        let vault = vault(&dir);

        let isolated = vault.isolate(&path, &sha(&content)).unwrap();

        assert_eq!(isolated.size(), content.len() as u64);
        let name = isolated.vault_name().to_owned();
        assert_eq!(name.len(), 32);
        assert!(!name.contains('.'));
        assert_eq!(copies(&dir), std::slice::from_ref(&name));
        assert_eq!(fs::read(&path).unwrap(), content);
        assert_eq!(read_copy(&vault, &name).unwrap(), content);

        let stored = fs::read(vault.path_of(&name).unwrap()).unwrap();
        assert!(!stored.starts_with(b"MZ"));
        assert!(
            !stored
                .windows(8)
                .any(|window| content.windows(8).any(|w| w == window))
        );
    }

    #[test]
    fn discarding_removes_the_copy_and_leaves_the_original() {
        let dir = TestDir::new();
        let path = dir.write("evil.exe", b"malware");
        let vault = vault(&dir);

        vault.isolate(&path, &sha(b"malware")).unwrap().discard();

        assert!(copies(&dir).is_empty());
        assert_eq!(fs::read(&path).unwrap(), b"malware");
    }

    #[test]
    fn a_file_that_changed_since_it_was_detected_is_not_isolated() {
        let dir = TestDir::new();
        let path = dir.write("evil.exe", b"something else now");
        let vault = vault(&dir);

        let result = vault.isolate(&path, &sha(b"malware")).map(|_| ());

        assert_eq!(result, Err(VaultError::Changed));
        assert!(copies(&dir).is_empty());
        assert_eq!(fs::read(&path).unwrap(), b"something else now");
    }

    #[test]
    fn a_missing_file_is_an_error() {
        let dir = TestDir::new();
        let vault = vault(&dir);

        let result = vault
            .isolate(&dir.path().join("missing.exe"), &sha(b""))
            .map(|_| ());

        assert!(matches!(result, Err(VaultError::Io(_))));
    }

    #[test]
    fn a_folder_is_not_isolated() {
        let dir = TestDir::new();
        dir.write("folder/file.txt", b"content");
        let vault = vault(&dir);

        let result = vault
            .isolate(&dir.path().join("folder"), &sha(b""))
            .map(|_| ());

        assert!(result.is_err());
        assert!(copies(&dir).is_empty());
    }

    #[test]
    fn the_key_is_kept_between_openings() {
        let dir = TestDir::new();
        let path = dir.write("evil.exe", b"malware");
        let name = {
            let isolated = vault(&dir).isolate(&path, &sha(b"malware")).unwrap();
            let name = isolated.vault_name().to_owned();
            // Leaves the copy in place, as a successful quarantine would.
            std::mem::forget(isolated);
            name
        };

        let reopened = vault(&dir);

        assert_eq!(read_copy(&reopened, &name).unwrap(), b"malware");
    }

    #[test]
    fn a_damaged_key_is_an_error_and_is_left_alone() {
        let dir = TestDir::new();
        let key_path = dir.write("quarantine/vault.key", b"too short");

        let result = FsQuarantineVault::open(&dir.path().join("quarantine")).map(|_| ());

        assert!(result.is_err());
        assert_eq!(fs::read(key_path).unwrap(), b"too short");
    }

    #[test]
    fn deleting_removes_the_copy_for_good() {
        let dir = TestDir::new();
        let path = dir.write("evil.exe", b"malware");
        let vault = vault(&dir);
        let isolated = vault.isolate(&path, &sha(b"malware")).unwrap();
        let name = isolated.vault_name().to_owned();
        std::mem::forget(isolated);

        assert_eq!(vault.delete(&name), Ok(()));
        assert!(copies(&dir).is_empty());
        assert_eq!(vault.delete(&name), Err(VaultError::NotFound));
    }

    /// The name comes from the database, which could have been tampered
    /// with: it must not reach files that are not copies.
    #[test]
    fn deleting_only_accepts_names_given_by_the_vault() {
        let dir = TestDir::new();
        let outside = dir.write("state.db", b"important");
        let vault = vault(&dir);
        let forged = [
            r"..\state.db",
            "../state.db",
            KEY_FILE,
            "",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcde",
            r"0123456789abcdef\123456789abcdef",
        ];

        for name in forged {
            assert_eq!(vault.delete(name), Err(VaultError::NotFound), "{name}");
        }
        assert_eq!(fs::read(outside).unwrap(), b"important");
        assert!(dir.path().join("quarantine").join(KEY_FILE).exists());
    }

    #[cfg(windows)]
    mod on_windows {
        use super::*;
        use crate::test_dir::create_junction;

        #[test]
        fn removing_the_original_leaves_only_the_copy() {
            let dir = TestDir::new();
            let content = fake_program();
            let path = dir.write("downloads/evil.exe", &content);
            let vault = vault(&dir);
            let isolated = vault.isolate(&path, &sha(&content)).unwrap();
            let name = isolated.vault_name().to_owned();

            isolated.remove_original().unwrap();

            assert!(!path.exists());
            assert_eq!(copies(&dir), std::slice::from_ref(&name));
            assert_eq!(read_copy(&vault, &name).unwrap(), content);
        }

        #[test]
        fn a_read_only_original_is_removed_too() {
            let dir = TestDir::new();
            let path = dir.write("evil.exe", b"malware");
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_readonly(true);
            fs::set_permissions(&path, permissions).unwrap();
            let vault = vault(&dir);

            vault
                .isolate(&path, &sha(b"malware"))
                .unwrap()
                .remove_original()
                .unwrap();

            assert!(!path.exists());
            assert_eq!(copies(&dir).len(), 1);
        }

        #[test]
        fn the_original_cannot_be_modified_while_it_is_isolated() {
            let dir = TestDir::new();
            let path = dir.write("evil.exe", b"malware");
            let vault = vault(&dir);

            let isolated = vault.isolate(&path, &sha(b"malware")).unwrap();
            let write = fs::write(&path, b"swapped");
            let delete = fs::remove_file(&path);
            isolated.discard();

            assert!(write.is_err());
            assert!(delete.is_err());
            assert_eq!(fs::read(&path).unwrap(), b"malware");
        }

        #[test]
        fn a_file_someone_is_writing_to_is_not_isolated() {
            let dir = TestDir::new();
            let path = dir.write("evil.exe", b"malware");
            let vault = vault(&dir);
            let writer = File::options().write(true).open(&path).unwrap();

            let result = vault.isolate(&path, &sha(b"malware")).map(|_| ());
            drop(writer);

            assert!(matches!(result, Err(VaultError::Io(_))));
            assert!(copies(&dir).is_empty());
            assert!(path.exists());
        }

        /// Threat AM-05, during the quarantine: the attacker tries to replace
        /// the folder of the detected file with a junction to another folder
        /// that has a file with the same name. While the vault holds the file
        /// open, Windows does not let the folder be renamed, and the deletion
        /// goes through the handle anyway.
        #[test]
        fn the_folder_of_an_isolated_file_cannot_be_swapped() {
            let dir = TestDir::new();
            let detected = dir.write("downloads/target.dll", b"malware");
            let victim = dir.write("system/target.dll", b"an important system file");
            let vault = vault(&dir);
            let isolated = vault.isolate(&detected, &sha(b"malware")).unwrap();

            let rename = fs::rename(dir.path().join("downloads"), dir.path().join("moved"));

            assert!(rename.is_err());
            isolated.remove_original().unwrap();
            assert!(!detected.exists());
            assert_eq!(fs::read(&victim).unwrap(), b"an important system file");
        }

        /// Threat AM-05, before the quarantine: the folder was already
        /// swapped when the vault opens the path, so the path leads to
        /// another file. Its content is not the one detected, so nothing is
        /// copied or deleted.
        #[test]
        fn a_folder_swapped_before_isolation_leaves_the_other_file_alone() {
            let dir = TestDir::new();
            let detected = dir.write("downloads/target.dll", b"malware");
            let victim = dir.write("system/target.dll", b"an important system file");
            let vault = vault(&dir);

            let downloads = dir.path().join("downloads");
            fs::rename(&downloads, dir.path().join("moved")).unwrap();
            create_junction(&downloads, &dir.path().join("system"));
            let result = vault.isolate(&detected, &sha(b"malware")).map(|_| ());

            assert_eq!(result, Err(VaultError::Changed));
            assert!(copies(&dir).is_empty());
            assert_eq!(fs::read(&victim).unwrap(), b"an important system file");
        }

        #[test]
        fn a_junction_is_not_isolated() {
            let dir = TestDir::new();
            dir.write("real/file.txt", b"content");
            let link = dir.path().join("link");
            create_junction(&link, &dir.path().join("real"));
            let vault = vault(&dir);

            let result = vault.isolate(&link, &sha(b"")).map(|_| ());

            assert!(result.is_err());
            assert!(dir.path().join("real").join("file.txt").exists());
        }
    }
}
