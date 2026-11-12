use std::sync::Arc;

use og_domain::{ScanEngine, ScanError, Verdict};

/// Use case: decide whether a block of data is malicious.
///
/// File handling, hashing and the clean-file cache are added on top of this by
/// the `ScanFile` use case (HU-03).
pub struct ScanData {
    engine: Arc<dyn ScanEngine>,
}

impl ScanData {
    pub fn new(engine: Arc<dyn ScanEngine>) -> Self {
        Self { engine }
    }

    /// An engine failure is returned as an error, never as a clean verdict.
    pub fn execute(&self, data: &[u8]) -> Result<Verdict, ScanError> {
        let detections = self.engine.scan(data)?;
        Ok(Verdict::from_detections(detections))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use og_domain::Detection;

    /// Engine that returns a fixed result regardless of the data.
    struct FixedEngine(Result<Vec<Detection>, ScanError>);

    impl ScanEngine for FixedEngine {
        fn scan(&self, _data: &[u8]) -> Result<Vec<Detection>, ScanError> {
            self.0.clone()
        }
    }

    fn use_case(result: Result<Vec<Detection>, ScanError>) -> ScanData {
        ScanData::new(Arc::new(FixedEngine(result)))
    }

    #[test]
    fn data_without_matches_is_clean() {
        let verdict = use_case(Ok(Vec::new())).execute(b"hello").unwrap();

        assert_eq!(verdict, Verdict::Clean);
    }

    #[test]
    fn data_with_matches_is_malicious() {
        let detection = Detection {
            rule: "Test_Threat".to_owned(),
            namespace: "default".to_owned(),
        };

        let verdict = use_case(Ok(vec![detection])).execute(b"hello").unwrap();

        assert_eq!(verdict.threat_name(), Some("Test_Threat"));
    }

    #[test]
    fn engine_failure_is_an_error_not_a_clean_verdict() {
        let result = use_case(Err(ScanError::Timeout)).execute(b"hello");

        assert_eq!(result, Err(ScanError::Timeout));
    }
}
