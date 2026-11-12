use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use og_domain::{HashBlocklist, Sha256};

use crate::walk::{WalkEvent, walk_files};

/// A problem loading rule files or the hash list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureError {
    Io {
        path: PathBuf,
        message: String,
    },
    /// A line of the hash list is not `<sha256> <threat name>`. 1-based.
    InvalidHashLine {
        line: usize,
    },
    /// The rules path contains no `.yar` or `.yara` file.
    NoRules {
        path: PathBuf,
    },
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureError::Io { path, message } => {
                write!(f, "{}: {message}", path.display())
            }
            SignatureError::InvalidHashLine { line } => {
                write!(f, "hash list line {line} is not `<sha256> <threat name>`")
            }
            SignatureError::NoRules { path } => {
                write!(f, "{}: no .yar or .yara files found", path.display())
            }
        }
    }
}

impl Error for SignatureError {}

fn io_error(path: &Path, error: impl fmt::Display) -> SignatureError {
    SignatureError::Io {
        path: path.to_path_buf(),
        message: error.to_string(),
    }
}

/// Known-malware hashes held in memory.
#[derive(Debug, Default)]
pub struct MemoryHashBlocklist {
    entries: HashMap<Sha256, String>,
}

impl MemoryHashBlocklist {
    /// Parses a hash list: one `<sha256> <threat name>` per line. Blank lines
    /// and lines starting with `#` are ignored.
    ///
    /// Any malformed line rejects the whole list, so a damaged file is noticed
    /// instead of silently losing entries.
    pub fn parse(text: &str) -> Result<Self, SignatureError> {
        let mut entries = HashMap::new();

        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            let invalid = SignatureError::InvalidHashLine { line: index + 1 };
            let Some((hash, name)) = line.split_once(char::is_whitespace) else {
                return Err(invalid);
            };
            let name = name.trim();
            let Some(hash) = Sha256::from_hex(hash) else {
                return Err(invalid);
            };
            if name.is_empty() {
                return Err(invalid);
            }

            entries.insert(hash, name.to_owned());
        }

        Ok(Self { entries })
    }

    /// Reads and parses a hash list file.
    pub fn load(path: &Path) -> Result<Self, SignatureError> {
        let text = fs::read_to_string(path).map_err(|error| io_error(path, error))?;
        Self::parse(&text)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl HashBlocklist for MemoryHashBlocklist {
    fn lookup(&self, hash: &Sha256) -> Option<String> {
        self.entries.get(hash).cloned()
    }
}

/// The text of one YARA rule file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSource {
    pub path: PathBuf,
    pub text: String,
}

/// Loads YARA rule sources from a file, or from every `.yar` and `.yara` file
/// under a folder. The result is sorted by path so builds are repeatable.
pub fn load_rule_sources(path: &Path) -> Result<Vec<RuleSource>, SignatureError> {
    let mut files = Vec::new();
    let mut failure = None;

    walk_files(path, &mut |event| match event {
        WalkEvent::File(file) => {
            // A file given directly is taken whatever its extension.
            if file == path || has_rule_extension(file) {
                files.push(file.to_path_buf());
            }
        }
        WalkEvent::SkippedLink(_) => {}
        WalkEvent::Error { path, message } => {
            failure.get_or_insert_with(|| io_error(path, message));
        }
    });

    if let Some(error) = failure {
        return Err(error);
    }
    if files.is_empty() {
        return Err(SignatureError::NoRules {
            path: path.to_path_buf(),
        });
    }
    files.sort();

    files
        .into_iter()
        .map(|file| {
            let text = fs::read_to_string(&file).map_err(|error| io_error(&file, error))?;
            Ok(RuleSource { path: file, text })
        })
        .collect()
}

fn has_rule_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("yar") || extension.eq_ignore_ascii_case("yara")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn parses_hashes_with_names_and_skips_comments() {
        let text =
            format!("# known malware\n\n{ABC} Trojan.Generic\n  {EMPTY}\tEmpty File Test \n");

        let list = MemoryHashBlocklist::parse(&text).unwrap();

        assert_eq!(list.len(), 2);
        assert_eq!(
            list.lookup(&Sha256::from_hex(ABC).unwrap()).as_deref(),
            Some("Trojan.Generic")
        );
        assert_eq!(
            list.lookup(&Sha256::from_hex(EMPTY).unwrap()).as_deref(),
            Some("Empty File Test")
        );
    }

    #[test]
    fn an_unknown_hash_is_not_found() {
        let list = MemoryHashBlocklist::parse(&format!("{ABC} Trojan.Generic")).unwrap();

        assert_eq!(list.lookup(&Sha256::from_hex(EMPTY).unwrap()), None);
    }

    #[test]
    fn an_empty_list_is_valid() {
        let list = MemoryHashBlocklist::parse("# nothing yet\n").unwrap();

        assert!(list.is_empty());
    }

    #[test]
    fn a_malformed_line_rejects_the_list_with_its_line_number() {
        let bad_hash = format!("{ABC} Good\nnot-a-hash Name\n");
        let missing_name = format!("{ABC}\n");
        let blank_name = format!("{ABC}   \n");

        for (text, line) in [(bad_hash, 2), (missing_name, 1), (blank_name, 1)] {
            let error = MemoryHashBlocklist::parse(&text).unwrap_err();

            assert_eq!(error, SignatureError::InvalidHashLine { line });
        }
    }

    #[test]
    fn loads_rule_files_from_a_folder_sorted_and_filtered() {
        let dir = TestDir::new();
        let b = dir.write("b.yara", b"rule B { condition: true }");
        let a = dir.write("nested/a.YAR", b"rule A { condition: true }");
        dir.write("readme.txt", b"not a rule");

        let sources = load_rule_sources(dir.path()).unwrap();

        let paths: Vec<_> = sources.iter().map(|source| source.path.clone()).collect();
        assert_eq!(paths, vec![b, a]);
        assert_eq!(sources[0].text, "rule B { condition: true }");
    }

    #[test]
    fn a_single_rule_file_is_loaded_whatever_its_extension() {
        let dir = TestDir::new();
        let file = dir.write("rules.txt", b"rule A { condition: true }");

        let sources = load_rule_sources(&file).unwrap();

        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].path, file);
    }

    #[test]
    fn a_folder_without_rules_is_an_error() {
        let dir = TestDir::new();
        dir.write("readme.txt", b"not a rule");

        let error = load_rule_sources(dir.path()).unwrap_err();

        assert_eq!(
            error,
            SignatureError::NoRules {
                path: dir.path().to_path_buf()
            }
        );
    }

    #[test]
    fn a_missing_rules_path_is_an_error() {
        let dir = TestDir::new();

        let error = load_rule_sources(&dir.path().join("missing")).unwrap_err();

        assert!(matches!(error, SignatureError::Io { .. }));
    }
}
