//! Installed signatures on disk (RF-06, HU-14, HU-56).
//!
//! ```text
//! signatures\
//!   compiled.key                key that seals the compiled rules
//!   2026112301\                 one folder per version
//!     package.ogsig             the signed package, as received
//!     rules.sealed              compiled rules, sealed
//!     hashes.sealed             list of known hashes, sealed
//! ```
//!
//! A new version is built in a `staging-*` folder and renamed into place only
//! when complete, so a version folder is never half written. Which version
//! is in use is recorded in `state.db`, not here.
//!
//! The service never compiles rules: it loads `rules.sealed`, which takes a
//! fraction of the memory compiling needs. If that file is missing, damaged
//! or from another engine version, a short-lived process compiles it again
//! from the package, whose signature is checked again first.

use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use og_domain::{
    InstallError, InstalledFiles, PackageInfo, SignatureInstaller, SignatureSetId, SignatureVersion,
};
use og_infra_fs::{KeyFile, MemoryHashBlocklist, SealError, SealingKey};
use og_infra_yara::{ENGINE_ID, YaraEngine};
use og_signatures::{PartKind, TrustedKey, VerifiedPackage, verify_package};

mod remote;

pub use remote::{FetchError, SourceUrl, UpdateIndex, download_package, fetch_index};

const PACKAGE_FILE: &str = "package.ogsig";
const RULES_FILE: &str = "rules.sealed";
const HASHES_FILE: &str = "hashes.sealed";
const KEY_FILE: &str = "compiled.key";
const STAGING_PREFIX: &str = "staging-";
const RULES_MARK: &[u8; 4] = b"OGCR";
const HASHES_MARK: &[u8; 4] = b"OGHL";
/// Compiler errors kept in a message: enough to fix a package, short enough
/// for an event.
const MAX_COMPILE_MESSAGES: usize = 5;

/// Signatures loaded and ready to scan with.
pub struct LoadedSignatures {
    pub engine: YaraEngine,
    pub blocklist: MemoryHashBlocklist,
    /// Identifies these signatures for the clean-file cache.
    pub signature_set: SignatureSetId,
}

/// Why the installed signatures could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// The compiled rules are missing, damaged or from another engine:
    /// compile them again with [`SignatureFolder::compile`].
    NeedsCompile(String),
    Io(String),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::NeedsCompile(reason) => {
                write!(f, "the compiled rules must be rebuilt: {reason}")
            }
            LoadError::Io(reason) => write!(f, "could not load the signatures: {reason}"),
        }
    }
}

impl Error for LoadError {}

/// The `signatures` folder of the data folder.
pub struct SignatureFolder {
    dir: PathBuf,
    keys: Vec<TrustedKey>,
}

impl SignatureFolder {
    /// Opens the folder, creating it if needed. Packages are accepted only
    /// if signed with one of `keys`.
    pub fn open(dir: &Path, keys: Vec<TrustedKey>) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        Ok(Self {
            dir: dir.to_owned(),
            keys,
        })
    }

    fn version_dir(&self, version: u64) -> PathBuf {
        self.dir.join(format!("{version:010}"))
    }

    /// The key that seals the compiled rules. If it is damaged it is
    /// replaced: the compiled files can always be rebuilt from the package.
    fn sealing_key(&self) -> io::Result<SealingKey> {
        SealingKey::load_or_create(&self.dir.join(KEY_FILE), KeyFile::ReplaceIfInvalid)
    }

    /// Loads the compiled rules and the hash list of an installed version.
    pub fn load(&self, installed: &SignatureVersion) -> Result<LoadedSignatures, LoadError> {
        let dir = self.version_dir(installed.version);
        let key = self
            .sealing_key()
            .map_err(|error| LoadError::Io(error.to_string()))?;
        let context = context(installed.version, &installed.package_sha256.to_string());

        let rules = unseal(&key, RULES_MARK, &context, &dir.join(RULES_FILE))?;
        let engine = YaraEngine::from_serialized(&rules).map_err(LoadError::NeedsCompile)?;
        drop(rules);

        let hashes = unseal(&key, HASHES_MARK, &context, &dir.join(HASHES_FILE))?;
        let hashes = String::from_utf8(hashes)
            .map_err(|_| LoadError::NeedsCompile("the hash list is not text".to_owned()))?;
        let blocklist = MemoryHashBlocklist::parse(&hashes)
            .map_err(|error| LoadError::NeedsCompile(error.to_string()))?;

        Ok(LoadedSignatures {
            engine,
            blocklist,
            signature_set: SignatureSetId::new(installed.package_sha256),
        })
    }

    /// Compiles the rules of an installed version again from its package.
    /// This is what the short-lived helper process runs (HU-56).
    ///
    /// The package is verified again, and must be the one recorded as
    /// installed: a package swapped on disk is not compiled.
    pub fn compile(&self, installed: &SignatureVersion) -> Result<u64, InstallError> {
        let dir = self.version_dir(installed.version);
        let package = fs::read(dir.join(PACKAGE_FILE)).map_err(install_io)?;
        let verified = self.verify(&package)?;
        if verified.sha256 != installed.package_sha256 || verified.version() != installed.version {
            return Err(InstallError::Rejected(
                "the stored package is not the one recorded as installed".to_owned(),
            ));
        }
        self.compile_into(&dir, &verified)
    }

    fn verify(&self, package: &[u8]) -> Result<VerifiedPackage, InstallError> {
        verify_package(package, &self.keys)
            .map_err(|error| InstallError::Rejected(error.to_string()))
    }

    /// Writes the sealed compiled rules and hash list of a package into
    /// `dir`. Returns the number of rules.
    fn compile_into(&self, dir: &Path, package: &VerifiedPackage) -> Result<u64, InstallError> {
        let mut sources = Vec::new();
        for part in package.parts_of(PartKind::Rules) {
            let source = std::str::from_utf8(&part.data)
                .map_err(|_| InstallError::Compile(format!("{} is not UTF-8 text", part.name)))?;
            sources.push(source);
        }
        let engine = YaraEngine::from_sources(sources.iter().copied()).map_err(|error| {
            let mut messages: Vec<&str> = error
                .messages
                .iter()
                .take(MAX_COMPILE_MESSAGES)
                .map(String::as_str)
                .collect();
            if error.messages.len() > MAX_COMPILE_MESSAGES {
                messages.push("...");
            }
            InstallError::Compile(messages.join("\n"))
        })?;
        let rules_count = engine.rule_count() as u64;

        let hash_list = std::str::from_utf8(package.hash_list())
            .map_err(|_| InstallError::Compile("hashes.txt is not UTF-8 text".to_owned()))?;
        MemoryHashBlocklist::parse(hash_list)
            .map_err(|error| InstallError::Compile(format!("hashes.txt: {error}")))?;

        let serialized = engine.serialize().map_err(InstallError::Compile)?;
        drop(engine);

        let key = self.sealing_key().map_err(install_io)?;
        let context = context(package.version(), &package.sha256.to_string());
        seal_file(
            &key,
            RULES_MARK,
            &context,
            &serialized,
            &dir.join(RULES_FILE),
        )?;
        seal_file(
            &key,
            HASHES_MARK,
            &context,
            hash_list.as_bytes(),
            &dir.join(HASHES_FILE),
        )?;
        Ok(rules_count)
    }

    fn staging_dir(&self) -> Result<PathBuf, InstallError> {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random)
            .map_err(|error| InstallError::Io(format!("no random numbers available: {error}")))?;
        let name: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let dir = self.dir.join(format!("{STAGING_PREFIX}{name}"));
        fs::create_dir(&dir).map_err(install_io)?;
        Ok(dir)
    }
}

impl SignatureInstaller for SignatureFolder {
    fn inspect(&self, package: &[u8]) -> Result<PackageInfo, InstallError> {
        let verified = self.verify(package)?;
        Ok(PackageInfo {
            version: verified.version(),
            published_at: verified.manifest.published_at,
            package_sha256: verified.sha256,
        })
    }

    fn install(&self, package: &[u8]) -> Result<Box<dyn InstalledFiles>, InstallError> {
        let verified = self.verify(package)?;
        let staging = self.staging_dir()?;

        let built = (|| {
            let mut file = File::create_new(staging.join(PACKAGE_FILE)).map_err(install_io)?;
            file.write_all(package).map_err(install_io)?;
            file.sync_all().map_err(install_io)?;
            self.compile_into(&staging, &verified)
        })();
        let rules_count = match built {
            Ok(count) => count,
            Err(error) => {
                let _ = fs::remove_dir_all(&staging);
                return Err(error);
            }
        };

        let target = self.version_dir(verified.version());
        // A folder for this version can only be left over from an attempt
        // that never became active: the version is newer than the active one.
        if target.exists()
            && let Err(error) = fs::remove_dir_all(&target)
        {
            let _ = fs::remove_dir_all(&staging);
            return Err(install_io(error));
        }
        if let Err(error) = fs::rename(&staging, &target) {
            let _ = fs::remove_dir_all(&staging);
            return Err(install_io(error));
        }

        Ok(Box::new(FsInstalledFiles {
            dir: target,
            rules_count,
            kept: false,
        }))
    }

    fn remove_others(&self, keep: &[u64]) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let is_version = name.len() == 10 && name.bytes().all(|byte| byte.is_ascii_digit());
            let obsolete = match name.parse::<u64>() {
                Ok(version) if is_version => !keep.contains(&version),
                _ => name.starts_with(STAGING_PREFIX),
            };
            if obsolete && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

struct FsInstalledFiles {
    dir: PathBuf,
    rules_count: u64,
    kept: bool,
}

impl InstalledFiles for FsInstalledFiles {
    fn rules_count(&self) -> u64 {
        self.rules_count
    }

    fn keep(mut self: Box<Self>) {
        self.kept = true;
    }

    fn undo(self: Box<Self>) {}
}

impl Drop for FsInstalledFiles {
    fn drop(&mut self) {
        if !self.kept {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

/// What the compiled files are bound to: a file sealed for another version,
/// another package or another engine does not open.
fn context(version: u64, package_sha256: &str) -> Vec<u8> {
    format!("{ENGINE_ID}\n{version}\n{package_sha256}").into_bytes()
}

fn install_io(error: io::Error) -> InstallError {
    InstallError::Io(error.to_string())
}

/// Seals `content` into `path`, through a temporary file renamed at the end
/// so that `path` is never half written.
fn seal_file(
    key: &SealingKey,
    mark: &[u8; 4],
    context: &[u8],
    content: &[u8],
    path: &Path,
) -> Result<(), InstallError> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);

    let written = (|| {
        let mut file = File::create(&temporary)?;
        key.seal(mark, context, &mut &content[..], &mut file)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    written.map_err(|error| {
        let _ = fs::remove_file(&temporary);
        install_io(error)
    })
}

fn unseal(
    key: &SealingKey,
    mark: &[u8; 4],
    context: &[u8],
    path: &Path,
) -> Result<Vec<u8>, LoadError> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(LoadError::NeedsCompile(format!(
                "{} is missing",
                path.display()
            )));
        }
        Err(error) => return Err(LoadError::Io(error.to_string())),
    };
    let mut content = Vec::new();
    match key.open(mark, context, &mut file, &mut content) {
        Ok(_) => Ok(content),
        Err(SealError::Corrupt) => Err(LoadError::NeedsCompile(format!(
            "{} is damaged or was built for other signatures or another engine",
            path.display()
        ))),
        Err(SealError::Io(error)) => Err(LoadError::Io(error.to_string())),
    }
}

#[cfg(test)]
mod tests;
