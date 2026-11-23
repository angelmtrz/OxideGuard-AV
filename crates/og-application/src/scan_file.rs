use std::error::Error;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use og_domain::{
    CleanCache, Detection, ExclusionKind, FileReader, HashBlocklist, ReadError, ScanEngine,
    ScanError, Sha256, SignatureSetId, Verdict,
};
use sha2::Digest;

use crate::exclusions::SharedExclusions;

/// Result of scanning one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReport {
    pub sha256: Sha256,
    pub size: u64,
    pub verdict: Verdict,
    /// True when the verdict came from the clean-file cache and the content
    /// was not read.
    pub cached: bool,
}

/// Why a file got no verdict. It must not be treated as clean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanFileError {
    Read(ReadError),
    Scan(ScanError),
    /// The user chose not to scan it (RF-08), with the kind of exclusion
    /// that covers it.
    Excluded(ExclusionKind),
}

impl fmt::Display for ScanFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanFileError::Read(error) => error.fmt(f),
            ScanFileError::Scan(error) => error.fmt(f),
            ScanFileError::Excluded(kind) => write!(f, "excluded by {}", kind.as_str()),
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

/// Computes the fingerprint of a signature set from its parts, such as each
/// rule source and the hash list.
///
/// The parts must be given in a stable order. Each one is hashed with its
/// length, so moving bytes from one part to the next changes the result.
pub fn signature_set_id<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> SignatureSetId {
    let mut hasher = sha2::Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    SignatureSetId::new(Sha256::from_bytes(hasher.finalize().into()))
}

struct Cache {
    store: Arc<dyn CleanCache>,
    signatures: SignatureSetId,
}

/// Use case: decide whether a file is malicious (RF-04, RF-07).
///
/// The content is read at most once and used for both the hash and the rule
/// scan. With a cache, a file already found clean is not read at all.
pub struct ScanFile {
    reader: Arc<dyn FileReader>,
    blocklist: Arc<dyn HashBlocklist>,
    engine: Arc<dyn ScanEngine>,
    cache: Option<Cache>,
    exclusions: Option<SharedExclusions>,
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
            cache: None,
            exclusions: None,
        }
    }

    /// Makes the scan skip what the user excluded. The exclusions are read
    /// again for each file, so a change applies from the next file on.
    ///
    /// For exclusions by location, the paths given to [`ScanFile::execute`]
    /// must be absolute.
    pub fn with_exclusions(mut self, exclusions: SharedExclusions) -> Self {
        self.exclusions = Some(exclusions);
        self
    }

    /// Enables the clean-file cache. `signatures` must identify the rules and
    /// hash list this use case was built with.
    pub fn with_cache(mut self, store: Arc<dyn CleanCache>, signatures: SignatureSetId) -> Self {
        self.cache = Some(Cache { store, signatures });
        self
    }

    pub fn execute(&self, path: &Path) -> Result<FileReport, ScanFileError> {
        let exclusions = self.exclusions.as_ref().map(SharedExclusions::current);
        if let Some(kind) = exclusions.as_ref().and_then(|set| set.excludes_file(path)) {
            return Err(ScanFileError::Excluded(kind));
        }

        let file = self.reader.open(path)?;
        // Taken before reading: if the file changes while it is being read,
        // the stored identity is the older one and simply never matches again.
        let identity = file.identity().cloned();

        if let (Some(cache), Some(identity)) = (&self.cache, &identity) {
            // A cache failure is not a scan failure: the file is scanned.
            if let Ok(Some(sha256)) = cache.store.lookup(identity, &cache.signatures) {
                return Ok(FileReport {
                    sha256,
                    size: identity.size,
                    verdict: Verdict::Clean,
                    cached: true,
                });
            }
        }

        let data = file.read()?;
        let sha256 = Sha256::from_bytes(sha2::Sha256::digest(&data).into());

        // An excluded hash gets no verdict, so it is not remembered as clean
        // either: removing the exclusion makes the file be scanned again.
        if exclusions.is_some_and(|set| set.excludes_hash(&sha256)) {
            return Err(ScanFileError::Excluded(ExclusionKind::Hash));
        }

        // A known hash is conclusive, so the slower rule scan is skipped.
        let detections = match self.blocklist.lookup(&sha256) {
            Some(threat_name) => vec![Detection::known_hash(threat_name)],
            None => self.engine.scan(&data)?,
        };
        let verdict = Verdict::from_detections(detections);

        if let (Some(cache), Some(identity), Verdict::Clean) = (&self.cache, &identity, &verdict) {
            // Failing to remember only costs a rescan next time.
            let _ = cache
                .store
                .record_clean(identity, &sha256, &cache.signatures);
        }

        Ok(FileReport {
            sha256,
            size: data.len() as u64,
            verdict,
            cached: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use og_domain::{CacheError, Exclusion, ExclusionSet, FileIdentity, OpenedFile};
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    struct FakeFile {
        identity: Option<FileIdentity>,
        content: Result<Vec<u8>, ReadError>,
        reads: Arc<AtomicUsize>,
    }

    impl OpenedFile for FakeFile {
        fn identity(&self) -> Option<&FileIdentity> {
            self.identity.as_ref()
        }

        fn read(self: Box<Self>) -> Result<Vec<u8>, ReadError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.content
        }
    }

    /// Reader that serves one fixed file and counts how often it is read.
    struct FakeReader {
        open_error: Option<ReadError>,
        identity: Mutex<Option<FileIdentity>>,
        content: Result<Vec<u8>, ReadError>,
        reads: Arc<AtomicUsize>,
    }

    impl FileReader for FakeReader {
        fn open(&self, _path: &Path) -> Result<Box<dyn OpenedFile>, ReadError> {
            if let Some(error) = &self.open_error {
                return Err(error.clone());
            }
            Ok(Box::new(FakeFile {
                identity: self.identity.lock().unwrap().clone(),
                content: self.content.clone(),
                reads: self.reads.clone(),
            }))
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

    /// Cache kept in memory, which can be told to fail.
    #[derive(Default)]
    struct FakeCache {
        entries: Mutex<HashMap<(FileIdentity, SignatureSetId), Sha256>>,
        failing: bool,
    }

    impl CleanCache for FakeCache {
        fn lookup(
            &self,
            file: &FileIdentity,
            signatures: &SignatureSetId,
        ) -> Result<Option<Sha256>, CacheError> {
            if self.failing {
                return Err(CacheError("broken".to_owned()));
            }
            let entries = self.entries.lock().unwrap();
            Ok(entries.get(&(file.clone(), *signatures)).copied())
        }

        fn record_clean(
            &self,
            file: &FileIdentity,
            sha256: &Sha256,
            signatures: &SignatureSetId,
        ) -> Result<(), CacheError> {
            if self.failing {
                return Err(CacheError("broken".to_owned()));
            }
            let mut entries = self.entries.lock().unwrap();
            entries.insert((file.clone(), *signatures), *sha256);
            Ok(())
        }
    }

    struct Fixture {
        reader: Arc<FakeReader>,
        engine: Arc<FakeEngine>,
        blocklist: Arc<FakeBlocklist>,
    }

    impl Fixture {
        fn new(scan: Result<Vec<Detection>, ScanError>) -> Self {
            Self {
                reader: Arc::new(FakeReader {
                    open_error: None,
                    identity: Mutex::new(None),
                    content: Ok(b"abc".to_vec()),
                    reads: Arc::new(AtomicUsize::new(0)),
                }),
                engine: Arc::new(FakeEngine {
                    result: scan,
                    scans: AtomicUsize::new(0),
                }),
                blocklist: Arc::new(FakeBlocklist(None)),
            }
        }

        fn clean() -> Self {
            Self::new(Ok(Vec::new()))
        }

        fn with_identity(self, identity: FileIdentity) -> Self {
            *self.reader.identity.lock().unwrap() = Some(identity);
            self
        }

        fn set_identity(&self, identity: FileIdentity) {
            *self.reader.identity.lock().unwrap() = Some(identity);
        }

        fn use_case(&self) -> ScanFile {
            ScanFile::new(
                self.reader.clone(),
                self.blocklist.clone(),
                self.engine.clone(),
            )
        }

        fn reads(&self) -> usize {
            self.reader.reads.load(Ordering::SeqCst)
        }

        fn scans(&self) -> usize {
            self.engine.scans.load(Ordering::SeqCst)
        }
    }

    fn rule_detection() -> Detection {
        Detection {
            rule: "Test_Rule".to_owned(),
            namespace: "default".to_owned(),
        }
    }

    fn identity() -> FileIdentity {
        FileIdentity {
            volume: "volume-a".to_owned(),
            file_id: 42,
            size: 3,
            last_write_time: 1000,
            usn: 7,
        }
    }

    fn signatures(tag: &[u8]) -> SignatureSetId {
        signature_set_id([tag])
    }

    fn path() -> &'static Path {
        Path::new("sample.bin")
    }

    #[test]
    fn clean_file_reports_hash_and_size() {
        let fixture = Fixture::clean();

        let report = fixture.use_case().execute(path()).unwrap();

        assert_eq!(report.verdict, Verdict::Clean);
        assert_eq!(report.sha256.to_string(), ABC_SHA256);
        assert_eq!(report.size, 3);
        assert!(!report.cached);
    }

    #[test]
    fn the_file_is_read_only_once() {
        let fixture = Fixture::new(Ok(vec![rule_detection()]));

        fixture.use_case().execute(path()).unwrap();

        assert_eq!(fixture.reads(), 1);
    }

    #[test]
    fn rule_match_is_malicious_and_keeps_the_hash() {
        let fixture = Fixture::new(Ok(vec![rule_detection()]));

        let report = fixture.use_case().execute(path()).unwrap();

        assert_eq!(report.verdict.threat_name(), Some("Test_Rule"));
        assert_eq!(report.sha256.to_string(), ABC_SHA256);
    }

    #[test]
    fn known_hash_is_malicious_without_running_the_engine() {
        let mut fixture = Fixture::clean();
        let known = Sha256::from_hex(ABC_SHA256).unwrap();
        fixture.blocklist = Arc::new(FakeBlocklist(Some((known, "Known.Malware"))));

        let report = fixture.use_case().execute(path()).unwrap();

        assert_eq!(report.verdict.threat_name(), Some("Known.Malware"));
        assert_eq!(fixture.scans(), 0);
    }

    #[test]
    fn a_file_that_cannot_be_opened_is_an_error_and_is_not_scanned() {
        let mut fixture = Fixture::clean();
        fixture.reader = Arc::new(FakeReader {
            open_error: Some(ReadError::NotRegularFile),
            identity: Mutex::new(None),
            content: Ok(Vec::new()),
            reads: Arc::new(AtomicUsize::new(0)),
        });

        let result = fixture.use_case().execute(path());

        assert_eq!(result, Err(ScanFileError::Read(ReadError::NotRegularFile)));
        assert_eq!(fixture.scans(), 0);
    }

    #[test]
    fn engine_failure_is_an_error_not_a_clean_verdict() {
        let fixture = Fixture::new(Err(ScanError::Timeout));

        let result = fixture.use_case().execute(path());

        assert_eq!(result, Err(ScanFileError::Scan(ScanError::Timeout)));
    }

    #[test]
    fn a_clean_file_is_served_from_the_cache_the_second_time() {
        let fixture = Fixture::clean().with_identity(identity());
        let use_case = fixture
            .use_case()
            .with_cache(Arc::new(FakeCache::default()), signatures(b"v1"));

        let first = use_case.execute(path()).unwrap();
        let second = use_case.execute(path()).unwrap();

        assert!(!first.cached);
        assert!(second.cached);
        assert_eq!(second.verdict, Verdict::Clean);
        assert_eq!(second.sha256, first.sha256);
        assert_eq!(second.size, 3);
        assert_eq!(fixture.reads(), 1);
        assert_eq!(fixture.scans(), 1);
    }

    #[test]
    fn a_changed_file_is_scanned_again() {
        let fixture = Fixture::clean().with_identity(identity());
        let use_case = fixture
            .use_case()
            .with_cache(Arc::new(FakeCache::default()), signatures(b"v1"));
        use_case.execute(path()).unwrap();

        // Same size and write time: only the change counter differs.
        fixture.set_identity(FileIdentity {
            usn: 8,
            ..identity()
        });
        let report = use_case.execute(path()).unwrap();

        assert!(!report.cached);
        assert_eq!(fixture.scans(), 2);
    }

    #[test]
    fn new_signatures_invalidate_the_cache() {
        let fixture = Fixture::clean().with_identity(identity());
        let cache = Arc::new(FakeCache::default());
        fixture
            .use_case()
            .with_cache(cache.clone(), signatures(b"v1"))
            .execute(path())
            .unwrap();

        let report = fixture
            .use_case()
            .with_cache(cache, signatures(b"v2"))
            .execute(path())
            .unwrap();

        assert!(!report.cached);
        assert_eq!(fixture.scans(), 2);
    }

    #[test]
    fn a_malicious_file_is_never_cached() {
        let fixture = Fixture::new(Ok(vec![rule_detection()])).with_identity(identity());
        let use_case = fixture
            .use_case()
            .with_cache(Arc::new(FakeCache::default()), signatures(b"v1"));

        use_case.execute(path()).unwrap();
        let second = use_case.execute(path()).unwrap();

        assert!(second.verdict.is_malicious());
        assert!(!second.cached);
        assert_eq!(fixture.scans(), 2);
    }

    #[test]
    fn a_file_without_identity_is_always_scanned() {
        let fixture = Fixture::clean();
        let use_case = fixture
            .use_case()
            .with_cache(Arc::new(FakeCache::default()), signatures(b"v1"));

        use_case.execute(path()).unwrap();
        let second = use_case.execute(path()).unwrap();

        assert!(!second.cached);
        assert_eq!(fixture.scans(), 2);
    }

    #[test]
    fn a_failing_cache_does_not_stop_the_scan() {
        let fixture = Fixture::clean().with_identity(identity());
        let cache = Arc::new(FakeCache {
            failing: true,
            ..FakeCache::default()
        });
        let use_case = fixture.use_case().with_cache(cache, signatures(b"v1"));

        let report = use_case.execute(path()).unwrap();

        assert_eq!(report.verdict, Verdict::Clean);
        assert!(!report.cached);
    }

    fn exclusions(kind: ExclusionKind, value: &str) -> SharedExclusions {
        let shared = SharedExclusions::default();
        shared.replace(ExclusionSet::new(&[Exclusion::new(kind, value).unwrap()]));
        shared
    }

    #[test]
    fn a_file_in_an_excluded_folder_is_not_even_opened() {
        let fixture = Fixture::new(Ok(vec![rule_detection()]));
        let use_case = fixture
            .use_case()
            .with_exclusions(exclusions(ExclusionKind::Path, r"C:\data\build"));

        let excluded = use_case.execute(Path::new(r"C:\data\build\sample.bin"));
        let scanned = use_case.execute(Path::new(r"C:\data\sample.bin"));

        assert_eq!(excluded, Err(ScanFileError::Excluded(ExclusionKind::Path)));
        assert!(scanned.unwrap().verdict.is_malicious());
        assert_eq!(fixture.reads(), 1);
    }

    #[test]
    fn a_file_with_an_excluded_extension_is_not_scanned() {
        let fixture = Fixture::new(Ok(vec![rule_detection()]));
        let use_case = fixture
            .use_case()
            .with_exclusions(exclusions(ExclusionKind::Extension, "log"));

        let result = use_case.execute(Path::new(r"C:\data\app.log"));

        assert_eq!(
            result,
            Err(ScanFileError::Excluded(ExclusionKind::Extension))
        );
        assert_eq!(fixture.scans(), 0);
    }

    #[test]
    fn a_file_with_an_excluded_hash_gets_no_verdict_and_is_not_cached() {
        let fixture = Fixture::new(Ok(vec![rule_detection()])).with_identity(identity());
        let cache = Arc::new(FakeCache::default());
        let use_case = fixture
            .use_case()
            .with_cache(cache.clone(), signatures(b"v1"))
            .with_exclusions(exclusions(ExclusionKind::Hash, ABC_SHA256));

        let result = use_case.execute(path());

        assert_eq!(result, Err(ScanFileError::Excluded(ExclusionKind::Hash)));
        assert_eq!(fixture.scans(), 0);
        assert!(cache.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn a_change_of_exclusions_applies_to_the_next_file() {
        let fixture = Fixture::new(Ok(vec![rule_detection()]));
        let shared = SharedExclusions::default();
        let use_case = fixture.use_case().with_exclusions(shared.clone());
        let file = Path::new(r"C:\data\build\sample.bin");

        let before = use_case.execute(file);
        shared.replace(ExclusionSet::new(&[Exclusion::new(
            ExclusionKind::Path,
            r"C:\data\build",
        )
        .unwrap()]));
        let during = use_case.execute(file);
        shared.replace(ExclusionSet::default());
        let after = use_case.execute(file);

        assert!(before.unwrap().verdict.is_malicious());
        assert_eq!(during, Err(ScanFileError::Excluded(ExclusionKind::Path)));
        assert!(after.unwrap().verdict.is_malicious());
    }

    #[test]
    fn the_signature_fingerprint_depends_on_content_and_boundaries() {
        let base = signature_set_id([b"ab".as_slice(), b"c".as_slice()]);

        assert_eq!(base, signature_set_id([b"ab".as_slice(), b"c".as_slice()]));
        assert_ne!(base, signature_set_id([b"a".as_slice(), b"bc".as_slice()]));
        assert_ne!(base, signature_set_id([b"abc".as_slice()]));
        assert_ne!(base, signature_set_id([b"ab".as_slice(), b"d".as_slice()]));
    }
}
