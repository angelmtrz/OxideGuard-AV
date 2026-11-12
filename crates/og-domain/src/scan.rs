use std::error::Error;
use std::fmt;

/// A single signature that matched the scanned data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// Name of the rule that matched. Shown to the user as the threat name.
    pub rule: String,
    /// Group the rule belongs to (for YARA, its namespace).
    pub namespace: String,
}

impl Detection {
    /// Namespace of detections that come from the list of known hashes.
    pub const KNOWN_HASH_NAMESPACE: &'static str = "known-hash";

    /// A detection by exact hash rather than by rule.
    pub fn known_hash(threat_name: String) -> Self {
        Self {
            rule: threat_name,
            namespace: Self::KNOWN_HASH_NAMESPACE.to_owned(),
        }
    }
}

/// Outcome of scanning one piece of data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    /// Always holds at least one detection; build it with
    /// [`Verdict::from_detections`].
    Malicious {
        detections: Vec<Detection>,
    },
}

impl Verdict {
    /// No detections means clean; anything else is malicious.
    pub fn from_detections(detections: Vec<Detection>) -> Self {
        if detections.is_empty() {
            Verdict::Clean
        } else {
            Verdict::Malicious { detections }
        }
    }

    pub fn is_malicious(&self) -> bool {
        matches!(self, Verdict::Malicious { .. })
    }

    /// Name to show for the threat: the first matching rule.
    pub fn threat_name(&self) -> Option<&str> {
        match self {
            Verdict::Clean => None,
            Verdict::Malicious { detections } => detections.first().map(|d| d.rule.as_str()),
        }
    }
}

/// Why a scan produced no verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// The engine gave up after its time limit (RNF-05). The caller decides
    /// what to do; the data must not be treated as clean.
    Timeout,
    /// Any other engine failure, with the engine's own description.
    Engine(String),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::Timeout => f.write_str("scan timed out"),
            ScanError::Engine(message) => write!(f, "scan engine error: {message}"),
        }
    }
}

impl Error for ScanError {}

/// Port for the detection engine (ADR-001).
///
/// Implementations must be shareable between threads: the service scans
/// several files at once with a single loaded rule set.
pub trait ScanEngine: Send + Sync {
    /// Returns every signature that matches `data`; an empty list means none.
    fn scan(&self, data: &[u8]) -> Result<Vec<Detection>, ScanError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detection(rule: &str) -> Detection {
        Detection {
            rule: rule.to_owned(),
            namespace: "default".to_owned(),
        }
    }

    #[test]
    fn no_detections_is_clean() {
        let verdict = Verdict::from_detections(Vec::new());

        assert_eq!(verdict, Verdict::Clean);
        assert!(!verdict.is_malicious());
        assert_eq!(verdict.threat_name(), None);
    }

    #[test]
    fn any_detection_is_malicious_and_named_after_the_first_rule() {
        let verdict = Verdict::from_detections(vec![detection("First"), detection("Second")]);

        assert!(verdict.is_malicious());
        assert_eq!(verdict.threat_name(), Some("First"));
    }
}
