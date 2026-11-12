use std::error::Error;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use og_domain::{
    Detection, FileReader, HashBlocklist, ReadError, ScanEngine, ScanError, Sha256, Verdict,
};
use sha2::Digest;

/// Result of scanning one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReport {
    pub sha256: Sha256,
    pub size: u64,
    pub verdict: Verdict,
}

/// Why a file got no verdict. It must not be treated as clean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanFileError {
    Read(ReadError),
    Scan(ScanError),
}

impl fmt::Display for ScanFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanFileError::Read(error) => error.fmt(f),
            ScanFileError::Scan(error) => error.fmt(f),
        }
    }
}

impl Error for ScanFileError {}

impl From<ReadError> for ScanFileError {
    fn from(error: ReadError) -> Self {
        ScanFileError::Read(error)
    }
}

impl From<ScanError> for ScanFileError {
    fn from(error: ScanError) -> Self {
        ScanFileError::Scan(error)
    }
}

/// Use case: decide whether a file is malicious (RF-04).
///
/// The content is read once and used for both the hash and the rule scan.
pub struct ScanFile {
    reader: Arc<dyn FileReader>,
    blocklist: Arc<dyn HashBlocklist>,
    engine: Arc<dyn ScanEngine>,
}

impl ScanFile {
    pub fn new(
        reader: Arc<dyn FileReader>,
        blocklist: Arc<dyn HashBlocklist>,
        engine: Arc<dyn ScanEngine>,
    ) -> Self {
        Self {
            reader,
            blocklist,
            engine,
        }
    }

    pub fn execute(&self, path: &Path) -> Result<FileReport, ScanFileError> {
        let data = self.reader.read(path)?;
        let sha256 = Sha256::from_bytes(sha2::Sha256::digest(&data).into());

        // A known hash is conclusive, so the slower rule scan is skipped.
        let detections = match self.blocklist.lookup(&sha256) {
            Some(threat_name) => vec![Detection::known_hash(threat_name)],
            None => self.engine.scan(&data)?,
        };

        Ok(FileReport {
            sha256,
            size: data.len() as u64,
            verdict: Verdict::from_detections(detections),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// Reader that returns fixed content and counts how often it is used.
    struct FakeReader {
        result: Result<Vec<u8>, ReadError>,
        reads: AtomicUsize,
    }

    impl FileReader for FakeReader {
        fn read(&self, _path: &Path) -> Result<Vec<u8>, ReadError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.result.clone()
        }
    }

    /// Blocklist with at most one known hash.
    struct FakeBlocklist(Option<(Sha256, &'static str)>);

    impl HashBlocklist for FakeBlocklist {
        fn lookup(&self, hash: &Sha256) -> Option<String> {
            match &self.0 {
                Some((known, name)) if known == hash => Some((*name).to_owned()),
                _ => None,
            }
        }
    }

    /// Engine that returns a fixed result and counts how often it is used.
    struct FakeEngine {
        result: Result<Vec<Detection>, ScanError>,
        scans: AtomicUsize,
    }

    impl ScanEngine for FakeEngine {
        fn scan(&self, _data: &[u8]) -> Result<Vec<Detection>, ScanError> {
            self.scans.fetch_add(1, Ordering::SeqCst);
            self.result.clone()
        }
    }

    struct Fixture {
        reader: Arc<FakeReader>,
        engine: Arc<FakeEngine>,
        use_case: ScanFile,
    }

    fn fixture(
        read: Result<Vec<u8>, ReadError>,
        known_hash: Option<(Sha256, &'static str)>,
        scan: Result<Vec<Detection>, ScanError>,
    ) -> Fixture {
        let reader = Arc::new(FakeReader {
            result: read,
            reads: AtomicUsize::new(0),
        });
        let engine = Arc::new(FakeEngine {
            result: scan,
            scans: AtomicUsize::new(0),
        });
        let use_case = ScanFile::new(
            reader.clone(),
            Arc::new(FakeBlocklist(known_hash)),
            engine.clone(),
        );
        Fixture {
            reader,
            engine,
            use_case,
        }
    }

    fn rule_detection() -> Detection {
        Detection {
            rule: "Test_Rule".to_owned(),
            namespace: "default".to_owned(),
        }
    }

    fn path() -> &'static Path {
        Path::new("sample.bin")
    }

    #[test]
    fn clean_file_reports_hash_and_size() {
        let fixture = fixture(Ok(b"abc".to_vec()), None, Ok(Vec::new()));

        let report = fixture.use_case.execute(path()).unwrap();

        assert_eq!(report.verdict, Verdict::Clean);
        assert_eq!(report.sha256.to_string(), ABC_SHA256);
        assert_eq!(report.size, 3);
    }

    #[test]
    fn the_file_is_read_only_once() {
        let fixture = fixture(Ok(b"abc".to_vec()), None, Ok(vec![rule_detection()]));

        fixture.use_case.execute(path()).unwrap();

        assert_eq!(fixture.reader.reads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rule_match_is_malicious_and_keeps_the_hash() {
        let fixture = fixture(Ok(b"abc".to_vec()), None, Ok(vec![rule_detection()]));

        let report = fixture.use_case.execute(path()).unwrap();

        assert_eq!(report.verdict.threat_name(), Some("Test_Rule"));
        assert_eq!(report.sha256.to_string(), ABC_SHA256);
    }

    #[test]
    fn known_hash_is_malicious_without_running_the_engine() {
        let known = Sha256::from_hex(ABC_SHA256).unwrap();
        let fixture = fixture(
            Ok(b"abc".to_vec()),
            Some((known, "Known.Malware")),
            Ok(Vec::new()),
        );

        let report = fixture.use_case.execute(path()).unwrap();

        assert_eq!(report.verdict.threat_name(), Some("Known.Malware"));
        assert_eq!(fixture.engine.scans.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn unreadable_file_is_an_error_and_is_not_scanned() {
        let fixture = fixture(Err(ReadError::NotRegularFile), None, Ok(Vec::new()));

        let result = fixture.use_case.execute(path());

        assert_eq!(result, Err(ScanFileError::Read(ReadError::NotRegularFile)));
        assert_eq!(fixture.engine.scans.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn engine_failure_is_an_error_not_a_clean_verdict() {
        let fixture = fixture(Ok(b"abc".to_vec()), None, Err(ScanError::Timeout));

        let result = fixture.use_case.execute(path());

        assert_eq!(result, Err(ScanFileError::Scan(ScanError::Timeout)));
    }
}
