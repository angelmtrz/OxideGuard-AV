//! [`ScanEngine`] implemented with YARA-X (ADR-001).

use std::error::Error;
use std::fmt;
use std::time::Duration;

use og_domain::{Detection, ScanEngine, ScanError};

/// Default limit for a single scan (RNF-05).
pub const DEFAULT_SCAN_TIMEOUT: Duration = Duration::from_secs(5);

/// Identifies the engine that compiled a set of rules. Saved rules are only
/// valid for the engine that saved them; this goes into the seal of the
/// saved file, so a file from another engine version is recompiled.
///
/// Must match the version of `yara-x` in Cargo.lock; a test checks it.
pub const ENGINE_ID: &str = "yara-x 1.23.0";

/// One or more rule sources failed to compile.
///
/// Holds every error found, not just the first, so a signature package can be
/// fixed in one pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleCompileError {
    pub messages: Vec<String>,
}

impl fmt::Display for RuleCompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} YARA rule source(s) failed to compile",
            self.messages.len()
        )?;
        for message in &self.messages {
            write!(f, "\n{message}")?;
        }
        Ok(())
    }
}

impl Error for RuleCompileError {}

/// Who wrote a rule and where it comes from, as its metadata says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleAttribution {
    pub rule: String,
    pub author: Option<String>,
    /// Link to the rule's source.
    pub reference: Option<String>,
    pub license: Option<String>,
}

/// Reads the attribution of a rule from its metadata.
///
/// The link is `source_url`, which community collections such as YARA Forge
/// use for the rule's original file; failing that, `reference`, which
/// usually points to an analysis of the threat.
fn attribution(rule: &yara_x::Rule<'_, '_>) -> RuleAttribution {
    let mut author = None;
    let mut source = None;
    let mut reference = None;
    let mut license = None;
    for (name, value) in rule.metadata() {
        let yara_x::MetaValue::String(text) = value else {
            continue;
        };
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        let slot = match name {
            "author" => &mut author,
            "source_url" => &mut source,
            "reference" => &mut reference,
            "license" => &mut license,
            _ => continue,
        };
        // The first value wins: a rule may repeat a field.
        slot.get_or_insert_with(|| text.to_owned());
    }
    RuleAttribution {
        rule: rule.identifier().to_owned(),
        author,
        reference: source.or(reference),
        license,
    }
}

/// A compiled YARA rule set ready to scan data.
pub struct YaraEngine {
    rules: yara_x::Rules,
    timeout: Duration,
}

impl YaraEngine {
    /// Compiles the given YARA sources into one rule set.
    ///
    /// If any source fails to compile, no engine is built: a rule set with
    /// silently missing rules would give a false sense of protection.
    pub fn from_sources<'a>(
        sources: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, RuleCompileError> {
        let mut compiler = yara_x::Compiler::new();
        let mut messages = Vec::new();

        for source in sources {
            if let Err(error) = compiler.add_source(source) {
                messages.push(error.to_string());
            }
        }

        if !messages.is_empty() {
            return Err(RuleCompileError { messages });
        }

        Ok(Self {
            rules: compiler.build(),
            timeout: DEFAULT_SCAN_TIMEOUT,
        })
    }

    /// Number of rules in the compiled set.
    pub fn rule_count(&self) -> usize {
        self.rules.iter().count()
    }

    /// Author, source and licence of every rule, for the attributions file
    /// of a signature package (HU-57).
    pub fn attributions(&self) -> Vec<RuleAttribution> {
        self.rules.iter().map(|rule| attribution(&rule)).collect()
    }

    /// The compiled rules in the engine's own binary form, so they can be
    /// loaded later without compiling again (HU-56).
    pub fn serialize(&self) -> Result<Vec<u8>, String> {
        self.rules.serialize().map_err(|error| error.to_string())
    }

    /// Loads rules saved with [`YaraEngine::serialize`] by this same engine
    /// version (see [`ENGINE_ID`]).
    ///
    /// The engine decodes the bytes without checking where they came from,
    /// so they must only come from a file this program sealed: the caller
    /// is responsible for that (see RUSTSEC-2025-0141 in `deny.toml`).
    pub fn from_serialized(bytes: &[u8]) -> Result<Self, String> {
        let rules = yara_x::Rules::deserialize(bytes).map_err(|error| error.to_string())?;
        Ok(Self {
            rules,
            timeout: DEFAULT_SCAN_TIMEOUT,
        })
    }

    /// Replaces the per-scan time limit.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl ScanEngine for YaraEngine {
    fn scan(&self, data: &[u8]) -> Result<Vec<Detection>, ScanError> {
        // A yara-x scanner cannot be shared between threads, so each call gets
        // its own. Reusing one per worker thread is a later optimization, to be
        // decided with the measurements of HU-05.
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(self.timeout);

        let results = scanner.scan(data).map_err(|error| match error {
            yara_x::errors::ScanError::Timeout => ScanError::Timeout,
            other => ScanError::Engine(other.to_string()),
        })?;

        Ok(results
            .matching_rules()
            .map(|rule| {
                let attribution = attribution(&rule);
                Detection {
                    rule: rule.identifier().to_owned(),
                    namespace: rule.namespace().to_owned(),
                    author: attribution.author,
                    reference: attribution.reference,
                }
            })
            .collect())
    }
}
