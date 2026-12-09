use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};

use og_domain::{IsolatedFile, QuarantineVault, RestoredFile, Sha256, VaultError};

use crate::sealed::{KeyFile, SealError, SealingKey};

/// Mark of the files in the vault.
const MARK: &[u8; 4] = b"OGQV";
const KEY_FILE: &str = "vault.key";

/// The quarantine vault: a folder of encrypted files (RF-05).
///
/// Each file is sealed (see `sealed.rs`) under a key created the first time
/// the vault is opened. The aim is that a quarantined file cannot run and is
/// not recognized by other security products, and that a damaged copy is
/// noticed; it is not to keep the content secret from an administrator, who
/// can read the key.
///
/// Nothing but the content is stored here. The original path and the rest
/// of the record live in the database.
pub struct FsQuarantineVault {
    dir: PathBuf,
    key: SealingKey,
}

impl FsQuarantineVault {
    /// Opens the vault in `dir`, creating the folder and the key if they do
    /// not exist.
    ///
    /// An existing key that cannot be used is an error and is left alone:
    /// replacing it would make every file in the vault unrecoverable.
    pub fn open(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let key = SealingKey::load_or_create(&dir.join(KEY_FILE), KeyFile::MustBeValid)?;
        Ok(Self {
            dir: dir.to_owned(),
            key,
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

    /// Reads a copy back, writing its content to `out`.
    fn read_copy(&self, copy: &Path, out: &mut dyn io::Write) -> Result<Sha256, VaultError> {
        let mut stored = File::open(copy).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => VaultError::NotFound,
            _ => io_error(error),
        })?;
        match self.key.open(MARK, b"", &mut stored, out) {
            Ok((sha256, _)) => Ok(sha256),
            Err(SealError::Corrupt) => Err(VaultError::Corrupt),
            Err(SealError::Io(error)) => Err(io_error(error)),
        }
    }

    /// Encrypts the open file into a new copy and checks the copy.
    fn copy_in(&self, source: &File, expected: &Sha256, copy: &Path) -> Result<u64, VaultError> {
        let mut out = File::options()
            .write(true)
            .create_new(true)
            .open(copy)
            .map_err(io_error)?;
        let mut source = source;
        let (sha256, size) = self
            .key
            .seal(MARK, b"", &mut source, &mut out)
            .map_err(io_error)?;
        if sha256 != *expected {
            return Err(VaultError::Changed);
        }
        // On disk before the original is touched.
        out.sync_all().map_err(io_error)?;
        drop(out);

        // Read back from the disk: the original is deleted only if what was
        // stored really gives the same content again.
        if self.read_copy(copy, &mut io::sink())? != *expected {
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
        getrandom::fill(&mut name_bytes)
            .map_err(|error| VaultError::Io(format!("no random numbers available: {error}")))?;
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

    fn restore(
        &self,
        vault_name: &str,
        expected: &Sha256,
        destination: &Path,
    ) -> Result<Box<dyn RestoredFile>, VaultError> {
        let copy = self.path_of(vault_name).ok_or(VaultError::NotFound)?;
        if !copy.is_file() {
            return Err(VaultError::NotFound);
        }

        // The folders stay open, so none can be swapped for a link while
        // the file is written.
        let (file, _folders) = create_restored(destination)?;
        let restored = FsRestoredFile {
            file: Some(file),
            kept: false,
        };

        let mut out = restored.file.as_ref().ok_or(VaultError::Corrupt)?;
        let sha256 = self.read_copy(&copy, &mut out)?;
        if sha256 != *expected {
            return Err(VaultError::Corrupt);
        }
        out.sync_all().map_err(io_error)?;
        Ok(Box::new(restored))
        // On any error above, dropping `restored` deletes the partial file.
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

struct FsRestoredFile {
    file: Option<File>,
    kept: bool,
}

impl RestoredFile for FsRestoredFile {
    fn keep(mut self: Box<Self>) {
        self.kept = true;
    }

    fn undo(self: Box<Self>) {}
}

impl Drop for FsRestoredFile {
    fn drop(&mut self) {
        if let (false, Some(file)) = (self.kept, self.file.take()) {
            // Through the handle that was written, like the quarantine.
            let _ = og_infra_windows::delete_on_close(&file);
        }
    }
}

fn io_error(error: io::Error) -> VaultError {
    VaultError::Io(error.to_string())
}

/// Opens the file to quarantine without following a link, with the right to
/// delete it, and so that nobody else can write to it or delete it meanwhile.
#[cfg(windows)]
fn open_for_isolation(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;

    const ERROR_SHARING_VIOLATION: i32 = 32;
    // Antivirus and indexers open new files for a moment; wait them out
    // instead of leaving the threat in place. Up to about one second.
    for _ in 0..10 {
        match File::options()
            .access_mode(win::GENERIC_READ | win::DELETE)
            .share_mode(win::FILE_SHARE_READ)
            .custom_flags(win::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            result => return result,
        }
    }
    File::options()
        .access_mode(win::GENERIC_READ | win::DELETE)
        .share_mode(win::FILE_SHARE_READ)
        .custom_flags(win::FILE_FLAG_OPEN_REPARSE_POINT)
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

/// Creates the file a restore writes to, refusing any path that goes through
/// a link (threat AM-04).
///
/// Each folder from the root down is opened on its own without following
/// reparse points, checked, and kept open without sharing the right to
/// delete it. A folder held that way cannot be renamed or replaced, so once
/// a folder is checked it stays what was checked, and the next one is
/// reached through it.
#[cfg(windows)]
fn create_restored(destination: &Path) -> Result<(File, Vec<File>), VaultError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    if !is_plain_absolute(destination) {
        return Err(VaultError::UnsafeDestination);
    }

    let parent = destination.parent().ok_or(VaultError::UnsafeDestination)?;
    let mut folders = Vec::new();
    // The root of the volume is not checked: it cannot be a link.
    for folder in parent
        .ancestors()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .skip(1)
    {
        let handle = File::options()
            .access_mode(win::FILE_READ_ATTRIBUTES)
            .share_mode(win::FILE_SHARE_READ | win::FILE_SHARE_WRITE)
            .custom_flags(win::FILE_FLAG_BACKUP_SEMANTICS | win::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(folder)
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => VaultError::MissingFolder,
                _ => io_error(error),
            })?;
        let metadata = handle.metadata().map_err(io_error)?;
        if metadata.file_attributes() & win::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(VaultError::UnsafeDestination);
        }
        if !metadata.is_dir() {
            return Err(VaultError::MissingFolder);
        }
        folders.push(handle);
    }

    let file = File::options()
        .access_mode(win::GENERIC_READ | win::GENERIC_WRITE | win::DELETE)
        .share_mode(0)
        .create_new(true)
        .custom_flags(win::FILE_FLAG_OPEN_REPARSE_POINT)
        .open(destination)
        .map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => VaultError::DestinationExists,
            io::ErrorKind::NotFound => VaultError::MissingFolder,
            _ => io_error(error),
        })?;
    Ok((file, folders))
}

/// True for an absolute path to a file with no `.` or `..` in it.
///
/// Checked on the text: splitting a path into components drops a `.` in the
/// middle, and a `\\?\` path hands `..` over as an ordinary name.
fn is_plain_absolute(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    let body = text.strip_prefix(r"\\?\").unwrap_or(text);
    path.is_absolute()
        && path.file_name().is_some()
        && !body
            .split(['\\', '/'])
            .any(|segment| segment == "." || segment == "..")
        && path
            .components()
            .all(|component| !matches!(component, Component::CurDir | Component::ParentDir))
}

#[cfg(not(windows))]
fn create_restored(destination: &Path) -> Result<(File, Vec<File>), VaultError> {
    if !is_plain_absolute(destination) {
        return Err(VaultError::UnsafeDestination);
    }
    let file = File::create_new(destination).map_err(|error| match error.kind() {
        io::ErrorKind::AlreadyExists => VaultError::DestinationExists,
        _ => io_error(error),
    })?;
    Ok((file, Vec::new()))
}

#[cfg(windows)]
mod win {
    pub const DELETE: u32 = 0x0001_0000;
    pub const GENERIC_READ: u32 = 0x8000_0000;
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    pub const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    pub const FILE_SHARE_READ: u32 = 0x0000_0001;
    pub const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    /// Needed to open a folder.
    pub const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    /// Opens a link itself instead of its target.
    pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;
    use sha2::Digest;

    /// Stand-in for a malicious program in tests that write it to disk.
    /// EICAR cannot be used there: the resident antivirus blocks reading it
    /// back (os error 225).
    fn fake_program() -> Vec<u8> {
        let mut content = b"MZ\x90\x00 fake program used by the quarantine tests ".to_vec();
        content.extend((0..300).map(|i| (i % 251) as u8));
        content
    }

    fn sha(content: &[u8]) -> Sha256 {
        Sha256::from_bytes(sha2::Sha256::digest(content).into())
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
        let mut out = Vec::new();
        vault.read_copy(&vault.path_of(name).unwrap(), &mut out)?;
        Ok(out)
    }

    /// Isolates a file and removes the original, as a quarantine does.
    fn quarantined(vault: &FsQuarantineVault, path: &Path, content: &[u8]) -> String {
        let isolated = vault.isolate(path, &sha(content)).unwrap();
        let name = isolated.vault_name().to_owned();
        isolated.remove_original().unwrap();
        name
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
        assert!(stored.starts_with(MARK));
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
        let name = quarantined(&vault(&dir), &path, b"malware");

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
        let name = quarantined(&vault, &path, b"malware");

        assert_eq!(vault.delete(&name), Ok(()));
        assert!(copies(&dir).is_empty());
        assert_eq!(vault.delete(&name), Err(VaultError::NotFound));
    }

    /// The name comes from the database, which could have been tampered
    /// with: it must not reach files that are not copies.
    #[test]
    fn only_names_given_by_the_vault_are_accepted() {
        let dir = TestDir::new();
        let outside = dir.write("state.db", b"important");
        let vault = vault(&dir);
        let destination = dir.path().join("restored.db");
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
            let restored = vault.restore(name, &sha(b"important"), &destination);
            assert!(matches!(restored, Err(VaultError::NotFound)), "{name}");
        }
        assert_eq!(fs::read(outside).unwrap(), b"important");
        assert!(dir.path().join("quarantine").join(KEY_FILE).exists());
        assert!(!destination.exists());
    }

    #[test]
    fn restoring_writes_the_original_content_and_keeps_the_copy() {
        let dir = TestDir::new();
        let content = fake_program();
        let path = dir.write("downloads/tool.exe", &content);
        let vault = vault(&dir);
        let name = quarantined(&vault, &path, &content);
        assert!(!path.exists());

        let restored = vault.restore(&name, &sha(&content), &path).unwrap();
        restored.keep();

        assert_eq!(fs::read(&path).unwrap(), content);
        assert_eq!(copies(&dir), [name]);
    }

    #[test]
    fn an_undone_restore_leaves_nothing_behind() {
        let dir = TestDir::new();
        let path = dir.write("tool.exe", b"program");
        let vault = vault(&dir);
        let name = quarantined(&vault, &path, b"program");

        vault
            .restore(&name, &sha(b"program"), &path)
            .unwrap()
            .undo();

        assert!(!path.exists());
        assert_eq!(copies(&dir).len(), 1);
    }

    #[test]
    fn an_existing_file_is_never_overwritten() {
        let dir = TestDir::new();
        let path = dir.write("tool.exe", b"program");
        let vault = vault(&dir);
        let name = quarantined(&vault, &path, b"program");
        fs::write(&path, b"a new file with the same name").unwrap();

        let result = vault.restore(&name, &sha(b"program"), &path).map(|_| ());

        assert_eq!(result, Err(VaultError::DestinationExists));
        assert_eq!(fs::read(&path).unwrap(), b"a new file with the same name");
    }

    #[test]
    fn a_missing_folder_is_reported() {
        let dir = TestDir::new();
        let path = dir.write("gone/tool.exe", b"program");
        let vault = vault(&dir);
        let name = quarantined(&vault, &path, b"program");
        fs::remove_dir(dir.path().join("gone")).unwrap();

        let result = vault.restore(&name, &sha(b"program"), &path).map(|_| ());

        assert_eq!(result, Err(VaultError::MissingFolder));
    }

    #[test]
    fn relative_paths_are_refused() {
        let dir = TestDir::new();
        let path = dir.write("tool.exe", b"program");
        let vault = vault(&dir);
        let name = quarantined(&vault, &path, b"program");

        // Built as text: joining `..` to a `\\?\` path resolves it at once.
        let plain = dir.path().to_str().unwrap();
        let plain = plain.strip_prefix(r"\\?\").unwrap_or(plain);
        for destination in [
            PathBuf::from("tool.exe"),
            PathBuf::from(format!(r"{plain}\sub\..\tool.exe")),
            PathBuf::from(format!(r"{plain}\.\tool.exe")),
        ] {
            let result = vault
                .restore(&name, &sha(b"program"), &destination)
                .map(|_| ());

            assert_eq!(
                result,
                Err(VaultError::UnsafeDestination),
                "{destination:?}"
            );
        }
    }

    #[test]
    fn a_damaged_copy_is_reported_and_nothing_is_left_behind() {
        let dir = TestDir::new();
        let content = fake_program();
        let path = dir.write("tool.exe", &content);
        let vault = vault(&dir);
        let name = quarantined(&vault, &path, &content);
        let copy = vault.path_of(&name).unwrap();
        let mut stored = fs::read(&copy).unwrap();
        let last = stored.len() - 1;
        stored[last] ^= 0x01;
        fs::write(&copy, stored).unwrap();

        let result = vault.restore(&name, &sha(&content), &path).map(|_| ());

        assert_eq!(result, Err(VaultError::Corrupt));
        assert!(!path.exists());
    }

    #[test]
    fn a_copy_with_another_hash_than_recorded_is_corrupt() {
        let dir = TestDir::new();
        let path = dir.write("tool.exe", b"program");
        let vault = vault(&dir);
        let name = quarantined(&vault, &path, b"program");

        let result = vault.restore(&name, &sha(b"other"), &path).map(|_| ());

        assert_eq!(result, Err(VaultError::Corrupt));
        assert!(!path.exists());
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

            quarantined(&vault, &path, b"malware");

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

        /// Threat AM-04: after the quarantine, the folder of the original is
        /// replaced by a junction to a sensitive folder, so that restoring
        /// plants the file there. The restore refuses the path.
        #[test]
        fn restoring_through_a_junction_is_refused() {
            let dir = TestDir::new();
            let path = dir.write("downloads/payload.dll", b"payload");
            dir.write("system/keep.txt", b"system folder");
            let vault = vault(&dir);
            let name = quarantined(&vault, &path, b"payload");

            let downloads = dir.path().join("downloads");
            fs::remove_dir(&downloads).unwrap();
            create_junction(&downloads, &dir.path().join("system"));
            let result = vault.restore(&name, &sha(b"payload"), &path).map(|_| ());

            assert_eq!(result, Err(VaultError::UnsafeDestination));
            assert!(!dir.path().join("system").join("payload.dll").exists());
        }

        /// The same attack with the junction higher up the path.
        #[test]
        fn a_junction_anywhere_in_the_path_is_refused() {
            let dir = TestDir::new();
            let path = dir.write("users/ana/downloads/payload.dll", b"payload");
            dir.write("system/ana/downloads/keep.txt", b"system folder");
            let vault = vault(&dir);
            let name = quarantined(&vault, &path, b"payload");

            let users = dir.path().join("users");
            fs::rename(&users, dir.path().join("old-users")).unwrap();
            create_junction(&users, &dir.path().join("system"));
            let result = vault.restore(&name, &sha(b"payload"), &path).map(|_| ());

            assert_eq!(result, Err(VaultError::UnsafeDestination));
            assert!(
                !dir.path()
                    .join("system")
                    .join("ana")
                    .join("downloads")
                    .join("payload.dll")
                    .exists()
            );
        }

        /// While a restore is writing, the folders of the destination cannot
        /// be swapped either.
        #[test]
        fn the_folders_of_a_restored_file_cannot_be_swapped_meanwhile() {
            let dir = TestDir::new();
            let path = dir.write("downloads/tool.exe", b"program");
            let vault = vault(&dir);
            let name = quarantined(&vault, &path, b"program");

            let (file, folders) = create_restored(&path).unwrap();
            let rename = fs::rename(dir.path().join("downloads"), dir.path().join("moved"));
            drop((file, folders));

            assert!(rename.is_err());
            vault.delete(&name).unwrap();
        }
    }
}
