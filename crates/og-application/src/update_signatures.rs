use std::error::Error;
use std::fmt;
use std::sync::Arc;

use og_domain::{
    EventData, EventKind, EventLog, InstallError, PackageInfo, Severity, SignatureInstaller,
    SignatureVersion, SignatureVersionStore, StoreError, Timestamp,
};

/// Why a package was not put in use. The version in use did not change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    Install(InstallError),
    /// Only a version above the one in use is accepted (RNF-12): an
    /// attacker could otherwise bring back old signatures that miss newer
    /// threats.
    NotNewer {
        offered: u64,
        active: u64,
    },
    Store(StoreError),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::Install(error) => error.fmt(f),
            UpdateError::NotNewer { offered, active } => write!(
                f,
                "version {offered} is not newer than the version in use, {active}"
            ),
            UpdateError::Store(error) => error.fmt(f),
        }
    }
}

impl Error for UpdateError {}

impl From<StoreError> for UpdateError {
    fn from(error: StoreError) -> Self {
        UpdateError::Store(error)
    }
}

/// Use case: put a signature package in use (RF-06, CU-04).
///
/// The switch is atomic: the new version's files are laid down beside the
/// old ones and the record of the version in use changes last, in one
/// transaction. A failure at any step leaves the previous version in use.
pub struct UpdateSignatures {
    installer: Arc<dyn SignatureInstaller>,
    versions: Arc<dyn SignatureVersionStore>,
    events: Arc<dyn EventLog>,
}

impl UpdateSignatures {
    pub fn new(
        installer: Arc<dyn SignatureInstaller>,
        versions: Arc<dyn SignatureVersionStore>,
        events: Arc<dyn EventLog>,
    ) -> Self {
        Self {
            installer,
            versions,
            events,
        }
    }

    pub fn execute(&self, package: &[u8], at: Timestamp) -> Result<SignatureVersion, UpdateError> {
        let info = self
            .installer
            .inspect(package)
            .map_err(|error| self.failed(UpdateError::Install(error), None, at))?;

        let active = self.versions.active()?;
        if let Some(active) = &active
            && info.version <= active.version
        {
            let error = UpdateError::NotNewer {
                offered: info.version,
                active: active.version,
            };
            return Err(self.failed(error, Some(&info), at));
        }

        let files = self
            .installer
            .install(package)
            .map_err(|error| self.failed(UpdateError::Install(error), Some(&info), at))?;

        let installed = SignatureVersion {
            version: info.version,
            package_sha256: info.package_sha256,
            rules_count: files.rules_count(),
            published_at: info.published_at,
            installed_at: at,
        };
        let event = EventData {
            sha256: Some(info.package_sha256),
            action: Some("signatures_updated".to_owned()),
            details: Some(format!(
                "version {} ({} rules) replaces {}",
                installed.version,
                installed.rules_count,
                active.as_ref().map_or_else(
                    || "no signatures".to_owned(),
                    |active| format!("version {}", active.version)
                )
            )),
            ..EventData::new(at, EventKind::Update, Severity::Info)
        };
        if let Err(error) = self.versions.activate(&installed, &event) {
            files.undo();
            return Err(UpdateError::Store(error));
        }
        files.keep();

        // The previous version stays on disk for now; anything older goes.
        let mut keep = vec![installed.version];
        keep.extend(active.map(|active| active.version));
        self.installer.remove_others(&keep);

        Ok(installed)
    }

    /// Records why an update failed and gives the error back.
    fn failed(&self, error: UpdateError, info: Option<&PackageInfo>, at: Timestamp) -> UpdateError {
        // A package refused for its signature or its version may be an
        // attack (AM-10), so it is reported as high.
        let severity = match &error {
            UpdateError::Install(InstallError::Io(_)) | UpdateError::Store(_) => Severity::Warning,
            _ => Severity::High,
        };
        let event = EventData {
            sha256: info.map(|info| info.package_sha256),
            action: Some("update_rejected".to_owned()),
            details: Some(error.to_string()),
            ..EventData::new(at, EventKind::Update, severity)
        };
        // The update failed either way; losing its event is secondary.
        let _ = self.events.record(&event);
        error
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use og_domain::{EventFilter, EventId, EventPage, InstalledFiles, Sha256};
    use std::sync::Mutex;

    /// What the fake installer did, in order.
    type Journal = Arc<Mutex<Vec<String>>>;

    struct FakeFiles {
        version: u64,
        journal: Journal,
    }

    impl InstalledFiles for FakeFiles {
        fn rules_count(&self) -> u64 {
            42
        }

        fn keep(self: Box<Self>) {
            self.journal
                .lock()
                .unwrap()
                .push(format!("keep {}", self.version));
        }

        fn undo(self: Box<Self>) {
            self.journal
                .lock()
                .unwrap()
                .push(format!("undo {}", self.version));
        }
    }

    /// Takes the package to be the version number as text.
    #[derive(Default)]
    struct FakeInstaller {
        journal: Journal,
        install_error: Option<InstallError>,
    }

    fn info(package: &[u8]) -> Result<PackageInfo, InstallError> {
        let version = std::str::from_utf8(package)
            .ok()
            .and_then(|text| text.parse().ok())
            .ok_or_else(|| InstallError::Rejected("invalid signature".to_owned()))?;
        Ok(PackageInfo {
            version,
            published_at: Timestamp::from_unix_seconds(0),
            package_sha256: Sha256::from_bytes([version as u8; 32]),
        })
    }

    impl SignatureInstaller for FakeInstaller {
        fn inspect(&self, package: &[u8]) -> Result<PackageInfo, InstallError> {
            info(package)
        }

        fn install(&self, package: &[u8]) -> Result<Box<dyn InstalledFiles>, InstallError> {
            let version = info(package)?.version;
            self.journal
                .lock()
                .unwrap()
                .push(format!("install {version}"));
            if let Some(error) = &self.install_error {
                return Err(error.clone());
            }
            Ok(Box::new(FakeFiles {
                version,
                journal: self.journal.clone(),
            }))
        }

        fn remove_others(&self, keep: &[u64]) {
            self.journal
                .lock()
                .unwrap()
                .push(format!("keep only {keep:?}"));
        }
    }

    #[derive(Default)]
    struct FakeStore {
        active: Mutex<Option<SignatureVersion>>,
        events: Mutex<Vec<EventData>>,
        failing: bool,
    }

    impl SignatureVersionStore for FakeStore {
        fn active(&self) -> Result<Option<SignatureVersion>, StoreError> {
            Ok(self.active.lock().unwrap().clone())
        }

        fn activate(
            &self,
            version: &SignatureVersion,
            event: &EventData,
        ) -> Result<(), StoreError> {
            if self.failing {
                return Err(StoreError("broken".to_owned()));
            }
            *self.active.lock().unwrap() = Some(version.clone());
            self.events.lock().unwrap().push(event.clone());
            Ok(())
        }
    }

    impl EventLog for FakeStore {
        fn record(&self, event: &EventData) -> Result<EventId, StoreError> {
            let mut events = self.events.lock().unwrap();
            events.push(event.clone());
            Ok(EventId(events.len() as i64))
        }

        fn query(
            &self,
            _filter: &EventFilter,
            _before: Option<EventId>,
            _limit: u32,
        ) -> Result<EventPage, StoreError> {
            unimplemented!("not used by the update")
        }
    }

    fn at() -> Timestamp {
        Timestamp::from_unix_seconds(1_795_000_000)
    }

    fn update(installer: &Arc<FakeInstaller>, store: &Arc<FakeStore>) -> UpdateSignatures {
        UpdateSignatures::new(installer.clone(), store.clone(), store.clone())
    }

    fn journal(installer: &FakeInstaller) -> Vec<String> {
        installer.journal.lock().unwrap().clone()
    }

    fn last_event(store: &FakeStore) -> EventData {
        store.events.lock().unwrap().last().cloned().unwrap()
    }

    #[test]
    fn the_first_package_is_installed_and_put_in_use() {
        let installer = Arc::new(FakeInstaller::default());
        let store = Arc::new(FakeStore::default());

        let installed = update(&installer, &store).execute(b"5", at()).unwrap();

        assert_eq!(installed.version, 5);
        assert_eq!(installed.rules_count, 42);
        assert_eq!(installed.installed_at, at());
        assert_eq!(store.active().unwrap(), Some(installed));
        assert_eq!(
            journal(&installer),
            ["install 5", "keep 5", "keep only [5]"]
        );
        let event = last_event(&store);
        assert_eq!(event.kind, EventKind::Update);
        assert_eq!(event.severity, Severity::Info);
        assert_eq!(
            event.details.as_deref(),
            Some("version 5 (42 rules) replaces no signatures")
        );
    }

    #[test]
    fn a_newer_package_replaces_the_one_in_use_and_keeps_it_on_disk() {
        let installer = Arc::new(FakeInstaller::default());
        let store = Arc::new(FakeStore::default());
        let update = update(&installer, &store);
        update.execute(b"5", at()).unwrap();

        update.execute(b"6", at()).unwrap();

        assert_eq!(store.active().unwrap().unwrap().version, 6);
        assert_eq!(journal(&installer).last().unwrap(), "keep only [6, 5]");
        assert_eq!(
            last_event(&store).details.as_deref(),
            Some("version 6 (42 rules) replaces version 5")
        );
    }

    /// RNF-12: an older or equal version is never installed.
    #[test]
    fn an_older_or_equal_version_is_refused_and_reported() {
        let installer = Arc::new(FakeInstaller::default());
        let store = Arc::new(FakeStore::default());
        let update = update(&installer, &store);
        update.execute(b"5", at()).unwrap();
        installer.journal.lock().unwrap().clear();

        for offered in [b"5", b"4"] {
            let result = update.execute(offered, at());

            assert!(
                matches!(result, Err(UpdateError::NotNewer { active: 5, .. })),
                "{result:?}"
            );
            let event = last_event(&store);
            assert_eq!(event.severity, Severity::High);
            assert_eq!(event.action.as_deref(), Some("update_rejected"));
        }
        assert!(journal(&installer).is_empty());
        assert_eq!(store.active().unwrap().unwrap().version, 5);
    }

    #[test]
    fn an_invalid_package_is_refused_and_reported() {
        let installer = Arc::new(FakeInstaller::default());
        let store = Arc::new(FakeStore::default());

        let result = update(&installer, &store).execute(b"forged", at());

        assert!(matches!(
            result,
            Err(UpdateError::Install(InstallError::Rejected(_)))
        ));
        assert!(journal(&installer).is_empty());
        assert_eq!(store.active().unwrap(), None);
        let event = last_event(&store);
        assert_eq!(event.severity, Severity::High);
        assert!(event.details.unwrap().contains("invalid signature"));
    }

    #[test]
    fn rules_that_do_not_compile_leave_the_version_in_use() {
        let installer = Arc::new(FakeInstaller::default());
        let store = Arc::new(FakeStore::default());
        update(&installer, &store).execute(b"5", at()).unwrap();
        let broken = Arc::new(FakeInstaller {
            install_error: Some(InstallError::Compile("syntax error".to_owned())),
            ..FakeInstaller::default()
        });

        let result = update(&broken, &store).execute(b"6", at());

        assert!(matches!(
            result,
            Err(UpdateError::Install(InstallError::Compile(_)))
        ));
        assert_eq!(store.active().unwrap().unwrap().version, 5);
        assert_eq!(journal(&broken), ["install 6"]);
        assert_eq!(last_event(&store).severity, Severity::High);
    }

    #[test]
    fn if_the_switch_fails_the_new_files_are_removed() {
        let installer = Arc::new(FakeInstaller::default());
        let store = Arc::new(FakeStore {
            failing: true,
            ..FakeStore::default()
        });

        let result = update(&installer, &store).execute(b"5", at());

        assert!(matches!(result, Err(UpdateError::Store(_))));
        assert_eq!(journal(&installer), ["install 5", "undo 5"]);
        assert_eq!(store.active().unwrap(), None);
    }
}
