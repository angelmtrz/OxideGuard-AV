use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::path::Path;

use crate::event::{EventData, StoreError};
use crate::hash::Sha256;
use crate::time::Timestamp;

/// What an exclusion matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExclusionKind {
    /// A file, or a folder with everything under it.
    Path,
    /// Every file with this extension.
    Extension,
    /// Every file opened by this program. Only real-time protection knows
    /// which program opens a file, so an on-demand scan ignores it.
    Process,
    /// Every file with this content.
    Hash,
}

impl ExclusionKind {
    pub const ALL: [ExclusionKind; 4] = [
        ExclusionKind::Path,
        ExclusionKind::Extension,
        ExclusionKind::Process,
        ExclusionKind::Hash,
    ];

    /// Stable name, used for storage.
    pub fn as_str(self) -> &'static str {
        match self {
            ExclusionKind::Path => "path",
            ExclusionKind::Extension => "extension",
            ExclusionKind::Process => "process",
            ExclusionKind::Hash => "hash",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// Why a value cannot be an exclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusionError {
    /// The value is not a well-formed path, extension or hash.
    Invalid(&'static str),
    /// The value would leave too much unprotected (CU-05, A1).
    TooBroad(&'static str),
}

impl fmt::Display for ExclusionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExclusionError::Invalid(reason) => write!(f, "invalid exclusion: {reason}"),
            ExclusionError::TooBroad(reason) => write!(f, "exclusion too broad: {reason}"),
        }
    }
}

impl Error for ExclusionError {}

/// Something the user chose not to scan (RF-08).
///
/// A value of this type has been validated and put in a canonical form, so
/// it can only be built with [`Exclusion::new`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Exclusion {
    kind: ExclusionKind,
    value: String,
}

/// Folders, relative to the root of a drive, that hold the system or every
/// program or user. Excluding one of them would switch off most of the
/// protection.
const BROAD_FOLDERS: [&str; 7] = [
    "windows",
    r"windows\system32",
    r"windows\syswow64",
    "program files",
    "program files (x86)",
    "programdata",
    "users",
];

/// Extensions of programs, scripts and other files that run code: the ones
/// malware arrives as.
const EXECUTABLE_EXTENSIONS: [&str; 30] = [
    "bat", "cmd", "com", "cpl", "dll", "drv", "efi", "exe", "hta", "jar", "js", "jse", "lnk",
    "msc", "msi", "msp", "ocx", "pif", "ps1", "psd1", "psm1", "scr", "sys", "vb", "vbe", "vbs",
    "wsc", "wsf", "wsh", "xll",
];

/// Programs that run code given by others. Excluding one would exclude
/// whatever a script or a command line makes it open.
const HOST_PROGRAMS: [&str; 14] = [
    "cmd.exe",
    "conhost.exe",
    "cscript.exe",
    "dllhost.exe",
    "explorer.exe",
    "msbuild.exe",
    "mshta.exe",
    "msiexec.exe",
    "powershell.exe",
    "pwsh.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "svchost.exe",
    "wscript.exe",
];

impl Exclusion {
    /// Validates a value and puts it in canonical form.
    ///
    /// The checks are made on the text alone, without looking at the disk.
    pub fn new(kind: ExclusionKind, value: &str) -> Result<Self, ExclusionError> {
        let value = value.trim();
        let value = match kind {
            ExclusionKind::Path => {
                let path = normalize_path(value).ok_or(ExclusionError::Invalid(
                    "a path must be absolute, without wildcards or relative parts",
                ))?;
                reject_broad_folder(&path)?;
                path
            }
            ExclusionKind::Extension => normalize_extension(value)?,
            ExclusionKind::Process => {
                let path = normalize_path(value).ok_or(ExclusionError::Invalid(
                    "a process must be the absolute path of a program",
                ))?;
                let lower = path.to_lowercase();
                if !lower.ends_with(".exe") {
                    return Err(ExclusionError::Invalid(
                        "a process must be the path of an .exe file",
                    ));
                }
                let name = lower.rsplit('\\').next().unwrap_or_default();
                if HOST_PROGRAMS.contains(&name) {
                    return Err(ExclusionError::TooBroad(
                        "this program runs code given by others",
                    ));
                }
                path
            }
            ExclusionKind::Hash => Sha256::from_hex(value)
                .ok_or(ExclusionError::Invalid(
                    "a hash must be 64 hexadecimal digits (SHA-256)",
                ))?
                .to_string(),
        };
        Ok(Self { kind, value })
    }

    pub fn kind(&self) -> ExclusionKind {
        self.kind
    }

    /// The value in canonical form.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// True if both exclude the same things. Windows paths do not
    /// distinguish upper and lower case, so neither does this.
    pub fn is_equivalent_to(&self, other: &Exclusion) -> bool {
        self.kind == other.kind && self.value.to_lowercase() == other.value.to_lowercase()
    }
}

/// Puts an absolute Windows path in canonical form: backslashes, no trailing
/// separator and no `\\?\` prefix. Returns `None` if it is not absolute or
/// has wildcards, relative parts or characters not allowed in a name.
fn normalize_path(text: &str) -> Option<String> {
    let text = text.replace('/', "\\");
    let text = match text.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned(),
    };

    let (root, rest) = if let Some(rest) = text.strip_prefix(r"\\") {
        // \\server\share is the root of a network path.
        let mut parts = rest.splitn(3, '\\');
        let server = parts.next().filter(|part| is_valid_component(part))?;
        let share = parts.next().filter(|part| is_valid_component(part))?;
        (
            format!(r"\\{server}\{share}"),
            parts.next().unwrap_or_default().to_owned(),
        )
    } else {
        let bytes = text.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || bytes[2] != b'\\'
        {
            return None;
        }
        (
            format!("{}:", char::from(bytes[0].to_ascii_uppercase())),
            text[3..].to_owned(),
        )
    };

    let rest = rest.strip_suffix('\\').unwrap_or(&rest);
    if rest.is_empty() {
        return Some(format!(r"{root}\"));
    }
    if !rest.split('\\').all(is_valid_component) {
        return None;
    }
    Some(format!(r"{root}\{rest}"))
}

fn is_valid_component(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && !component
            .chars()
            .any(|c| matches!(c, '*' | '?' | '<' | '>' | '|' | '"' | ':' | '\\') || c.is_control())
}

/// The part of a canonical path after its root, in lower case.
fn below_root(path: &str) -> String {
    let rest = match path.strip_prefix(r"\\") {
        Some(network) => network.splitn(3, '\\').nth(2).unwrap_or_default(),
        None => path.get(3..).unwrap_or_default(),
    };
    rest.to_lowercase()
}

fn reject_broad_folder(path: &str) -> Result<(), ExclusionError> {
    let below = below_root(path);
    if below.is_empty() {
        return Err(ExclusionError::TooBroad("a whole drive or network share"));
    }
    if BROAD_FOLDERS.contains(&below.as_str()) {
        return Err(ExclusionError::TooBroad("a system folder"));
    }
    // \Users\<name>: everything a user has.
    if below.starts_with(r"users\") && below.matches('\\').count() == 1 {
        return Err(ExclusionError::TooBroad("a whole user profile"));
    }
    Ok(())
}

fn normalize_extension(text: &str) -> Result<String, ExclusionError> {
    let text = text.strip_prefix('*').unwrap_or(text);
    let extension = text.strip_prefix('.').unwrap_or(text).to_lowercase();

    let well_formed = !extension.is_empty()
        && extension.len() <= 16
        && extension
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !well_formed {
        return Err(ExclusionError::Invalid(
            "an extension is 1 to 16 letters or digits, such as log",
        ));
    }
    if EXECUTABLE_EXTENSIONS.contains(&extension.as_str()) {
        return Err(ExclusionError::TooBroad(
            "files with this extension run code",
        ));
    }
    Ok(extension)
}

/// Identifier of a stored exclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExclusionId(pub i64);

/// An exclusion with the record of who added it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredExclusion {
    pub id: ExclusionId,
    pub exclusion: Exclusion,
    pub note: Option<String>,
    /// Who added it: the SID of the administrator when it is known.
    pub created_by: String,
    pub created_at: Timestamp,
}

/// An exclusion about to be stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewExclusion {
    pub exclusion: Exclusion,
    pub note: Option<String>,
    pub created_by: String,
    pub created_at: Timestamp,
}

/// The stored exclusions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExclusionListing {
    pub exclusions: Vec<StoredExclusion>,
    /// Stored rows that are not valid exclusions and were left out. The
    /// store only accepts valid ones, so anything here was put there by
    /// other means (threat AM-15).
    pub rejected: u32,
}

/// Port for the stored list of exclusions.
pub trait ExclusionStore: Send + Sync {
    /// Stores the exclusion and records `audit` in the event history, both
    /// or neither.
    fn add(&self, exclusion: &NewExclusion, audit: &EventData) -> Result<ExclusionId, StoreError>;

    /// Deletes the exclusion and records `audit`, both or neither. Returns
    /// false, and records nothing, if there is no such exclusion.
    fn remove(&self, id: ExclusionId, audit: &EventData) -> Result<bool, StoreError>;

    fn list(&self) -> Result<ExclusionListing, StoreError>;
}

/// The exclusions in force, ready to be checked against each file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExclusionSet {
    /// Lower case, without a trailing separator.
    paths: Vec<String>,
    extensions: HashSet<String>,
    processes: HashSet<String>,
    hashes: HashSet<Sha256>,
}

impl ExclusionSet {
    pub fn new<'a>(exclusions: impl IntoIterator<Item = &'a Exclusion>) -> Self {
        let mut set = Self::default();
        for exclusion in exclusions {
            let value = exclusion.value.to_lowercase();
            match exclusion.kind {
                ExclusionKind::Path => set.paths.push(value),
                ExclusionKind::Extension => {
                    set.extensions.insert(value);
                }
                ExclusionKind::Process => {
                    set.processes.insert(value);
                }
                ExclusionKind::Hash => {
                    // The value was validated when the exclusion was built.
                    if let Some(hash) = Sha256::from_hex(&value) {
                        set.hashes.insert(hash);
                    }
                }
            }
        }
        set
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
            && self.extensions.is_empty()
            && self.processes.is_empty()
            && self.hashes.is_empty()
    }

    /// Returns which kind of exclusion covers the file at `path`, by its
    /// location or its extension.
    ///
    /// The path must be absolute. One that is not, or that is not valid
    /// text, matches nothing: when in doubt the file is scanned.
    pub fn excludes_file(&self, path: &Path) -> Option<ExclusionKind> {
        if self.paths.is_empty() && self.extensions.is_empty() {
            return None;
        }
        let path = normalize_path(path.to_str()?)?.to_lowercase();

        let by_path = self.paths.iter().any(|excluded| {
            path.strip_prefix(excluded.as_str()).is_some_and(|rest| {
                // Only whole names match: C:\data does not cover C:\database.
                rest.is_empty() || rest.starts_with('\\')
            })
        });
        if by_path {
            return Some(ExclusionKind::Path);
        }

        let name = path.rsplit('\\').next().unwrap_or_default();
        let extension = name.rsplit_once('.').map(|(_, extension)| extension)?;
        self.extensions
            .contains(extension)
            .then_some(ExclusionKind::Extension)
    }

    /// True if files opened by the program at `path` are not scanned.
    pub fn excludes_process(&self, path: &Path) -> bool {
        if self.processes.is_empty() {
            return false;
        }
        path.to_str()
            .and_then(normalize_path)
            .is_some_and(|path| self.processes.contains(&path.to_lowercase()))
    }

    pub fn excludes_hash(&self, hash: &Sha256) -> bool {
        self.hashes.contains(hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn exclusion(kind: ExclusionKind, value: &str) -> Exclusion {
        Exclusion::new(kind, value).unwrap_or_else(|error| panic!("{value}: {error}"))
    }

    fn set(exclusions: &[(ExclusionKind, &str)]) -> ExclusionSet {
        let exclusions: Vec<Exclusion> = exclusions
            .iter()
            .map(|(kind, value)| exclusion(*kind, value))
            .collect();
        ExclusionSet::new(&exclusions)
    }

    #[test]
    fn paths_are_put_in_canonical_form() {
        let cases = [
            (r"c:\Proyectos\build", r"C:\Proyectos\build"),
            (r"C:\Proyectos\build\", r"C:\Proyectos\build"),
            ("C:/Proyectos/build", r"C:\Proyectos\build"),
            (r"  D:\datos\app.log  ", r"D:\datos\app.log"),
            (r"\\?\C:\Proyectos\build", r"C:\Proyectos\build"),
            (
                r"\\servidor\compartido\build",
                r"\\servidor\compartido\build",
            ),
            (
                r"\\?\UNC\servidor\compartido\build",
                r"\\servidor\compartido\build",
            ),
        ];

        for (input, expected) in cases {
            assert_eq!(exclusion(ExclusionKind::Path, input).value(), expected);
        }
    }

    #[test]
    fn malformed_paths_are_rejected() {
        let invalid = [
            "",
            "build",
            r"build\cache",
            r"\build",
            r"C:build",
            r"C:\build\..\Windows",
            r"C:\build\.\cache",
            r"C:\build\*.tmp",
            r"C:\build\cache?",
            r"C:\build\\cache",
            r"C:\build\a:b",
            r"\\servidor",
        ];

        for value in invalid {
            assert!(
                matches!(
                    Exclusion::new(ExclusionKind::Path, value),
                    Err(ExclusionError::Invalid(_))
                ),
                "{value}"
            );
        }
    }

    #[test]
    fn paths_that_cover_too_much_are_rejected() {
        let broad = [
            r"C:\",
            "c:/",
            r"\\?\C:\",
            r"\\servidor\compartido",
            r"\\servidor\compartido\",
            r"C:\Windows",
            r"c:\WINDOWS\",
            r"C:\Windows\System32",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
            r"C:\Users",
            r"C:\Users\Ana",
            r"D:\Users\Ana\",
        ];

        for value in broad {
            assert!(
                matches!(
                    Exclusion::new(ExclusionKind::Path, value),
                    Err(ExclusionError::TooBroad(_))
                ),
                "{value}"
            );
        }
    }

    #[test]
    fn folders_inside_the_broad_ones_are_accepted() {
        for value in [
            r"C:\Users\Ana\Proyectos",
            r"C:\Program Files\MiApp",
            r"C:\Windows\Temp",
            r"C:\ProgramData\MiApp\cache",
        ] {
            assert!(
                Exclusion::new(ExclusionKind::Path, value).is_ok(),
                "{value}"
            );
        }
    }

    #[test]
    fn extensions_are_normalized_and_checked() {
        assert_eq!(exclusion(ExclusionKind::Extension, "log").value(), "log");
        assert_eq!(exclusion(ExclusionKind::Extension, ".LOG").value(), "log");
        assert_eq!(exclusion(ExclusionKind::Extension, "*.Tmp").value(), "tmp");

        for value in [
            "",
            ".",
            "*",
            "*.*",
            "a b",
            "tar.gz",
            "ñ",
            "abcdefghijklmnopq",
        ] {
            assert!(
                matches!(
                    Exclusion::new(ExclusionKind::Extension, value),
                    Err(ExclusionError::Invalid(_))
                ),
                "{value}"
            );
        }
        for value in ["exe", "*.exe", ".DLL", "ps1", "js", "lnk"] {
            assert!(
                matches!(
                    Exclusion::new(ExclusionKind::Extension, value),
                    Err(ExclusionError::TooBroad(_))
                ),
                "{value}"
            );
        }
    }

    #[test]
    fn processes_must_be_full_paths_of_programs_that_are_not_hosts() {
        assert_eq!(
            exclusion(ExclusionKind::Process, r"c:\tools\compilador.EXE").value(),
            r"C:\tools\compilador.EXE"
        );

        for value in ["compilador.exe", r"C:\tools\compilador", r"C:\tools\"] {
            assert!(
                matches!(
                    Exclusion::new(ExclusionKind::Process, value),
                    Err(ExclusionError::Invalid(_))
                ),
                "{value}"
            );
        }
        for value in [
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe",
            r"C:\Windows\explorer.exe",
        ] {
            assert!(
                matches!(
                    Exclusion::new(ExclusionKind::Process, value),
                    Err(ExclusionError::TooBroad(_))
                ),
                "{value}"
            );
        }
    }

    #[test]
    fn hashes_are_normalized_to_lower_case() {
        assert_eq!(
            exclusion(ExclusionKind::Hash, &ABC.to_uppercase()).value(),
            ABC
        );
        assert!(matches!(
            Exclusion::new(ExclusionKind::Hash, "abc123"),
            Err(ExclusionError::Invalid(_))
        ));
    }

    #[test]
    fn equivalence_ignores_case_but_not_kind() {
        let a = exclusion(ExclusionKind::Path, r"C:\Proyectos\Build");
        let b = exclusion(ExclusionKind::Path, r"c:\proyectos\build\");
        let c = exclusion(ExclusionKind::Path, r"C:\Proyectos\Build2");

        assert!(a.is_equivalent_to(&b));
        assert!(!a.is_equivalent_to(&c));
    }

    #[test]
    fn a_path_exclusion_covers_the_file_or_everything_under_the_folder() {
        let set = set(&[
            (ExclusionKind::Path, r"C:\Proyectos\build"),
            (ExclusionKind::Path, r"D:\datos\app.log"),
        ]);

        for path in [
            r"C:\Proyectos\build",
            r"C:\Proyectos\build\a.obj",
            r"c:\PROYECTOS\Build\deep\er\a.obj",
            r"\\?\C:\Proyectos\build\a.obj",
            "C:/Proyectos/build/a.obj",
            r"D:\datos\app.log",
        ] {
            assert_eq!(
                set.excludes_file(Path::new(path)),
                Some(ExclusionKind::Path),
                "{path}"
            );
        }
        for path in [
            r"C:\Proyectos\builds\a.obj",
            r"C:\Proyectos\build2",
            r"C:\Proyectos",
            r"C:\Proyectos\a.obj",
            r"E:\Proyectos\build\a.obj",
            r"D:\datos\app.log.bak",
            r"build\a.obj",
        ] {
            assert_eq!(set.excludes_file(Path::new(path)), None, "{path}");
        }
    }

    #[test]
    fn a_path_with_relative_parts_matches_nothing() {
        let set = set(&[(ExclusionKind::Path, r"C:\Proyectos\build")]);

        // It would resolve outside the excluded folder.
        let path = Path::new(r"C:\Proyectos\build\..\..\Windows\evil.exe");

        assert_eq!(set.excludes_file(path), None);
    }

    #[test]
    fn an_extension_exclusion_looks_only_at_the_last_extension() {
        let set = set(&[(ExclusionKind::Extension, "log")]);

        assert_eq!(
            set.excludes_file(Path::new(r"C:\datos\App.LOG")),
            Some(ExclusionKind::Extension)
        );
        for path in [
            r"C:\datos\app.log.exe",
            r"C:\datos\log",
            r"C:\datos.log\app",
            r"C:\datos\app.logs",
        ] {
            assert_eq!(set.excludes_file(Path::new(path)), None, "{path}");
        }
    }

    #[test]
    fn processes_and_hashes_are_matched_exactly() {
        let set = set(&[
            (ExclusionKind::Process, r"C:\tools\compilador.exe"),
            (ExclusionKind::Hash, ABC),
        ]);

        assert!(set.excludes_process(Path::new(r"c:\TOOLS\compilador.exe")));
        assert!(!set.excludes_process(Path::new(r"C:\otros\compilador.exe")));
        assert!(set.excludes_hash(&Sha256::from_hex(ABC).unwrap()));
        assert!(!set.excludes_hash(&Sha256::from_bytes([0; 32])));
        // A process exclusion says nothing about the program's own file.
        assert_eq!(
            set.excludes_file(Path::new(r"C:\tools\compilador.exe")),
            None
        );
    }

    #[test]
    fn an_empty_set_excludes_nothing() {
        let set = ExclusionSet::default();

        assert!(set.is_empty());
        assert_eq!(set.excludes_file(Path::new(r"C:\datos\app.log")), None);
        assert!(!set.excludes_process(Path::new(r"C:\tools\compilador.exe")));
    }
}
