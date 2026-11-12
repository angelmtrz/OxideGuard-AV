//! [`ScanEngine`] implemented with YARA-X (ADR-001).

use std::error::Error;
use std::fmt;
use std::time::Duration;

use og_domain::{Detection, ScanEngine, ScanError};

/// Default limit for a single scan (RNF-05).
pub const DEFAULT_SCAN_TIMEOUT: Duration = Duration::from_secs(5);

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
            .map(|rule| Detection {
                rule: rule.identifier().to_owned(),
                namespace: rule.namespace().to_owned(),
            })
            .collect())
    }
}
