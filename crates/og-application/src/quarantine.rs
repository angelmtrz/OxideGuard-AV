use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use og_domain::{
    Detection, EventData, EventKind, NewQuarantineItem, QuarantineId, QuarantineItem,
    QuarantineStatus, QuarantineStore, QuarantineVault, Severity, Sha256, StoreError, Timestamp,
    VaultError, is_system_path,
};

/// Builds the event for a threat found in a file. `action` says what was
/// done with it: `none`, `quarantined` and so on.
pub fn detection_event(
    path: &Path,
    sha256: &Sha256,
    detection: &Detection,
    action: &str,
    at: Timestamp,
) -> EventData {
    EventData {
        file_path: Some(path.display().to_string()),
        sha256: Some(*sha256),
        threat_name: Some(detection.rule.clone()),
        rule_author: detection.author.clone(),
        rule_reference: detection.reference.clone(),
        action: Some(action.to_owned()),
        ..EventData::new(at, EventKind::Detection, Severity::High)
    }
}

/// A detected file to take out of circulation.
#[derive(Debug, Clone, Copy)]
pub struct QuarantineRequest<'a> {
    pub path: &'a Path,
    /// Hash of the content that was detected.
    pub sha256: &'a Sha256,
    /// What detected it; its rule name is the threat name.
    pub detection: &'a Detection,
    /// Allows quarantining a file inside the Windows folder. Only after the
    /// user has confirmed it (threat AM-12).
    pub allow_system_path: bool,
    pub at: Timestamp,
}

/// Why a file was not quarantined. It is still where it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuarantineError {
    /// The file is inside the Windows folder and the request did not allow
    /// that.
    SystemPath,
    Vault(VaultError),
    Store(StoreError),
}

impl fmt::Display for QuarantineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QuarantineError::SystemPath => {
                f.write_str("files in the Windows folder need confirmation")
            }
            QuarantineError::Vault(error) => error.fmt(f),
            QuarantineError::Store(error) => error.fmt(f),
        }
    }
}

impl Error for QuarantineError {}

/// Use case: move a detected file to the quarantine vault (RF-05).
///
/// The steps are ordered so that a failure, or the process dying half way,
/// never loses the file: the original is deleted last, once its encrypted
/// copy has been verified and recorded.
pub struct QuarantineFile {
    vault: Arc<dyn QuarantineVault>,
    store: Arc<dyn QuarantineStore>,
}

impl QuarantineFile {
    pub fn new(vault: Arc<dyn QuarantineVault>, store: Arc<dyn QuarantineStore>) -> Self {
        Self { vault, store }
    }

    pub fn execute(&self, request: QuarantineRequest<'_>) -> Result<QuarantineId, QuarantineError> {
        if !request.allow_system_path && is_system_path(request.path) {
            return Err(QuarantineError::SystemPath);
        }

        let isolated = self
            .vault
            .isolate(request.path, request.sha256)
            .map_err(QuarantineError::Vault)?;

        let item = NewQuarantineItem {
            original_path: request.path.display().to_string(),
            vault_name: isolated.vault_name().to_owned(),
            sha256: *request.sha256,
            file_size: isolated.size(),
            threat_name: request.detection.rule.clone(),
            quarantined_at: request.at,
        };
        let event = detection_event(
            request.path,
            request.sha256,
            request.detection,
            "quarantined",
            request.at,
        );
        let id = match self.store.add(&item, &event) {
            Ok(id) => id,
            Err(error) => {
                isolated.discard();
                return Err(QuarantineError::Store(error));
            }
        };

        if let Err(error) = isolated.remove_original() {
            // The vault has already discarded its copy. The record goes too,
            // and the history tells that the file is still in its place.
            let failure = EventData {
                file_path: item.original_path.into(),
                sha256: Some(item.sha256),
                threat_name: Some(item.threat_name),
                action: Some("quarantine_failed".to_owned()),
                details: Some(format!("the file could not be removed: {error}")),
                ..EventData::new(request.at, EventKind::Error, Severity::High)
            };
            // If this fails as well there is nothing better to do than to
            // report the first error: the file is still there to be found.
            let _ = self.store.abandon(id, &failure);
            return Err(QuarantineError::Vault(error));
        }

        Ok(id)
    }
}

/// Why a quarantined item was not deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteQuarantinedError {
    /// There is no item with that identifier.
    NotFound,
    /// The item was already restored or deleted.
    NotInQuarantine(QuarantineStatus),
    Vault(VaultError),
    Store(StoreError),
}

impl fmt::Display for DeleteQuarantinedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeleteQuarantinedError::NotFound => f.write_str("no such quarantined item"),
            DeleteQuarantinedError::NotInQuarantine(status) => {
                write!(f, "the item is not in quarantine: {}", status.as_str())
            }
            DeleteQuarantinedError::Vault(error) => error.fmt(f),
            DeleteQuarantinedError::Store(error) => error.fmt(f),
        }
    }
}

impl Error for DeleteQuarantinedError {}

impl From<StoreError> for DeleteQuarantinedError {
    fn from(error: StoreError) -> Self {
        DeleteQuarantinedError::Store(error)
    }
}

/// Use case: delete a quarantined file for good (RF-05, CU-03).
pub struct DeleteQuarantined {
    vault: Arc<dyn QuarantineVault>,
    store: Arc<dyn QuarantineStore>,
}

impl DeleteQuarantined {
    pub fn new(vault: Arc<dyn QuarantineVault>, store: Arc<dyn QuarantineStore>) -> Self {
        Self { vault, store }
    }

    /// `actor` identifies who asked, when it is known.
    pub fn execute(
        &self,
        id: QuarantineId,
        actor: Option<&str>,
        at: Timestamp,
    ) -> Result<QuarantineItem, DeleteQuarantinedError> {
        let item = self
            .store
            .get(id)?
            .ok_or(DeleteQuarantinedError::NotFound)?;
        if item.status != QuarantineStatus::Quarantined {
            return Err(DeleteQuarantinedError::NotInQuarantine(item.status));
        }

        match self.vault.delete(&item.vault_name) {
            // A copy that is already gone is what was wanted. It happens if
            // an earlier attempt deleted it and then failed to record it.
            Ok(()) | Err(VaultError::NotFound) => {}
            Err(error) => return Err(DeleteQuarantinedError::Vault(error)),
        }

        let event = EventData {
            file_path: Some(item.original_path.clone()),
            sha256: Some(item.sha256),
            threat_name: Some(item.threat_name.clone()),
            actor: actor.map(str::to_owned),
            action: Some("deleted".to_owned()),
            ..EventData::new(at, EventKind::Detection, Severity::Info)
        };
        if !self
            .store
            .resolve(id, QuarantineStatus::Deleted, at, &event)?
        {
            return Err(DeleteQuarantinedError::NotFound);
        }

        Ok(QuarantineItem {
            status: QuarantineStatus::Deleted,
            resolved_at: Some(at),
            ..item
        })
    }
}

/// A quarantined file to give back.
#[derive(Debug, Clone, Copy)]
pub struct RestoreRequest<'a> {
    pub id: QuarantineId,
    /// Where to write it. `None` means its original path.
    pub destination: Option<&'a Path>,
    /// Who asked: the SID of the administrator when it is known.
    pub actor: &'a str,
    pub at: Timestamp,
}

/// A file that left the quarantine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    pub item: QuarantineItem,
    pub destination: PathBuf,
    /// False if the copy could not be removed from the vault. It is no
    /// longer referenced and only takes space.
    pub copy_removed: bool,
}

/// Why a quarantined item was not restored. Nothing was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreQuarantinedError {
    NotFound,
    NotInQuarantine(QuarantineStatus),
    /// With [`VaultError::Corrupt`], the item is now marked as corrupt.
    Vault(VaultError),
    Store(StoreError),
}

impl fmt::Display for RestoreQuarantinedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RestoreQuarantinedError::NotFound => f.write_str("no such quarantined item"),
            RestoreQuarantinedError::NotInQuarantine(status) => {
                write!(f, "the item is not in quarantine: {}", status.as_str())
            }
            RestoreQuarantinedError::Vault(error) => error.fmt(f),
            RestoreQuarantinedError::Store(error) => error.fmt(f),
        }
    }
}

impl Error for RestoreQuarantinedError {}

impl From<StoreError> for RestoreQuarantinedError {
    fn from(error: StoreError) -> Self {
        RestoreQuarantinedError::Store(error)
    }
}

/// Use case: give a quarantined file back (RF-05, CU-03 A1).
///
/// Checking that the caller is an administrator, and writing with the
/// caller's identity rather than the service's, is the job of whoever
/// receives the request: the vault writes with the identity of the process
/// that calls it.
///
/// The restored file is detected again on the next scan unless its hash is
/// excluded; offering that is up to the caller.
pub struct RestoreQuarantined {
    vault: Arc<dyn QuarantineVault>,
    store: Arc<dyn QuarantineStore>,
}

impl RestoreQuarantined {
    pub fn new(vault: Arc<dyn QuarantineVault>, store: Arc<dyn QuarantineStore>) -> Self {
        Self { vault, store }
    }

    pub fn execute(
        &self,
        request: RestoreRequest<'_>,
    ) -> Result<Restored, RestoreQuarantinedError> {
        let item = self
            .store
            .get(request.id)?
            .ok_or(RestoreQuarantinedError::NotFound)?;
        if item.status != QuarantineStatus::Quarantined {
            return Err(RestoreQuarantinedError::NotInQuarantine(item.status));
        }
        let destination = request
            .destination
            .map_or_else(|| PathBuf::from(&item.original_path), Path::to_path_buf);

        let restored = match self
            .vault
            .restore(&item.vault_name, &item.sha256, &destination)
        {
            Ok(restored) => restored,
            Err(VaultError::Corrupt) => {
                // CU-03 A3: the item can never be recovered, so it says so.
                let event = EventData {
                    file_path: Some(item.original_path.clone()),
                    sha256: Some(item.sha256),
                    threat_name: Some(item.threat_name.clone()),
                    actor: Some(request.actor.to_owned()),
                    action: Some("restore_failed".to_owned()),
                    details: Some("the copy in the vault is damaged".to_owned()),
                    ..EventData::new(request.at, EventKind::Error, Severity::Warning)
                };
                self.store
                    .resolve(request.id, QuarantineStatus::Corrupt, request.at, &event)?;
                return Err(RestoreQuarantinedError::Vault(VaultError::Corrupt));
            }
            Err(error) => return Err(RestoreQuarantinedError::Vault(error)),
        };

        let destination_text = destination.display().to_string();
        let details = (destination_text != item.original_path)
            .then(|| format!("original path: {}", item.original_path));
        // Putting a detected file back weakens the protection.
        let event = EventData {
            file_path: Some(destination_text),
            sha256: Some(item.sha256),
            threat_name: Some(item.threat_name.clone()),
            actor: Some(request.actor.to_owned()),
            action: Some("restored".to_owned()),
            details,
            ..EventData::new(request.at, EventKind::Detection, Severity::Warning)
        };
        match self
            .store
            .resolve(request.id, QuarantineStatus::Restored, request.at, &event)
        {
            Ok(true) => restored.keep(),
            Ok(false) => {
                restored.undo();
                return Err(RestoreQuarantinedError::NotFound);
            }
            Err(error) => {
                restored.undo();
                return Err(RestoreQuarantinedError::Store(error));
            }
        }

        let copy_removed = matches!(
            self.vault.delete(&item.vault_name),
            Ok(()) | Err(VaultError::NotFound)
        );
        Ok(Restored {
            item: QuarantineItem {
                status: QuarantineStatus::Restored,
                resolved_at: Some(request.at),
                ..item
            },
            destination,
            copy_removed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use og_domain::{IsolatedFile, RestoredFile};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// What the fake vault and its files did, in order.
    type Journal = Arc<Mutex<Vec<String>>>;

    struct FakeIsolated {
        journal: Journal,
        removal: Result<(), VaultError>,
    }

    impl IsolatedFile for FakeIsolated {
        fn vault_name(&self) -> &str {
            "0123456789abcdef0123456789abcdef"
        }

        fn size(&self) -> u64 {
            68
        }

        fn remove_original(self: Box<Self>) -> Result<(), VaultError> {
            self.journal.lock().unwrap().push("remove".to_owned());
            self.removal
        }

        fn discard(self: Box<Self>) {
            self.journal.lock().unwrap().push("discard".to_owned());
        }
    }

    struct FakeVault {
        journal: Journal,
        isolate: Result<(), VaultError>,
        removal: Result<(), VaultError>,
        delete: Result<(), VaultError>,
        restore: Result<(), VaultError>,
    }

    impl FakeVault {
        fn working() -> Self {
            Self {
                journal: Journal::default(),
                isolate: Ok(()),
                removal: Ok(()),
                delete: Ok(()),
                restore: Ok(()),
            }
        }
    }

    struct FakeRestored {
        journal: Journal,
    }

    impl RestoredFile for FakeRestored {
        fn keep(self: Box<Self>) {
            self.journal.lock().unwrap().push("keep".to_owned());
        }

        fn undo(self: Box<Self>) {
            self.journal.lock().unwrap().push("undo".to_owned());
        }
    }

    impl QuarantineVault for FakeVault {
        fn isolate(
            &self,
            _path: &Path,
            _expected: &Sha256,
        ) -> Result<Box<dyn IsolatedFile>, VaultError> {
            self.journal.lock().unwrap().push("isolate".to_owned());
            self.isolate.clone()?;
            Ok(Box::new(FakeIsolated {
                journal: self.journal.clone(),
                removal: self.removal.clone(),
            }))
        }

        fn delete(&self, vault_name: &str) -> Result<(), VaultError> {
            self.journal
                .lock()
                .unwrap()
                .push(format!("delete {vault_name}"));
            self.delete.clone()
        }

        fn restore(
            &self,
            _vault_name: &str,
            _expected: &Sha256,
            destination: &Path,
        ) -> Result<Box<dyn RestoredFile>, VaultError> {
            self.journal
                .lock()
                .unwrap()
                .push(format!("restore {}", destination.display()));
            self.restore.clone()?;
            Ok(Box::new(FakeRestored {
                journal: self.journal.clone(),
            }))
        }
    }

    #[derive(Default)]
    struct FakeStore {
        items: Mutex<Vec<QuarantineItem>>,
        events: Mutex<Vec<EventData>>,
        failing: AtomicBool,
    }

    impl QuarantineStore for FakeStore {
        fn add(
            &self,
            item: &NewQuarantineItem,
            event: &EventData,
        ) -> Result<QuarantineId, StoreError> {
            if self.failing.load(Ordering::SeqCst) {
                return Err(StoreError("broken".to_owned()));
            }
            let mut items = self.items.lock().unwrap();
            let id = QuarantineId(items.len() as i64 + 1);
            items.push(QuarantineItem {
                id,
                original_path: item.original_path.clone(),
                vault_name: item.vault_name.clone(),
                sha256: item.sha256,
                file_size: item.file_size,
                threat_name: item.threat_name.clone(),
                status: QuarantineStatus::Quarantined,
                quarantined_at: item.quarantined_at,
                resolved_at: None,
            });
            self.events.lock().unwrap().push(event.clone());
            Ok(id)
        }

        fn abandon(&self, id: QuarantineId, event: &EventData) -> Result<bool, StoreError> {
            let mut items = self.items.lock().unwrap();
            let before = items.len();
            items.retain(|item| item.id != id);
            self.events.lock().unwrap().push(event.clone());
            Ok(items.len() < before)
        }

        fn resolve(
            &self,
            id: QuarantineId,
            status: QuarantineStatus,
            at: Timestamp,
            event: &EventData,
        ) -> Result<bool, StoreError> {
            if self.failing.load(Ordering::SeqCst) {
                return Err(StoreError("broken".to_owned()));
            }
            let mut items = self.items.lock().unwrap();
            let Some(item) = items
                .iter_mut()
                .find(|item| item.id == id && item.status == QuarantineStatus::Quarantined)
            else {
                return Ok(false);
            };
            item.status = status;
            item.resolved_at = Some(at);
            self.events.lock().unwrap().push(event.clone());
            Ok(true)
        }

        fn get(&self, id: QuarantineId) -> Result<Option<QuarantineItem>, StoreError> {
            let items = self.items.lock().unwrap();
            Ok(items.iter().find(|item| item.id == id).cloned())
        }

        fn list(&self) -> Result<Vec<QuarantineItem>, StoreError> {
            Ok(self.items.lock().unwrap().clone())
        }
    }

    fn now() -> Timestamp {
        Timestamp::from_unix_seconds(1_794_562_245)
    }

    fn sha() -> Sha256 {
        Sha256::from_hex(ABC).unwrap()
    }

    /// What the tests quarantine for: a rule with its attribution.
    fn detection() -> &'static Detection {
        static DETECTION: std::sync::LazyLock<Detection> = std::sync::LazyLock::new(|| Detection {
            author: Some("Ana Analyst".to_owned()),
            reference: Some("https://example.com/rules/test.yar".to_owned()),
            ..Detection::new("Test.Threat", "default")
        });
        &DETECTION
    }

    fn request<'a>(path: &'a Path, sha256: &'a Sha256) -> QuarantineRequest<'a> {
        QuarantineRequest {
            path,
            sha256,
            detection: detection(),
            allow_system_path: false,
            at: now(),
        }
    }

    fn journal(vault: &FakeVault) -> Vec<String> {
        vault.journal.lock().unwrap().clone()
    }

    #[test]
    fn the_original_is_removed_only_after_the_copy_is_recorded() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let use_case = QuarantineFile::new(vault.clone(), store.clone());
        let path = Path::new(r"C:\Users\Ana\Downloads\evil.exe");

        let id = use_case.execute(request(path, &sha())).unwrap();

        assert_eq!(journal(&vault), ["isolate", "remove"]);
        let item = store.get(id).unwrap().unwrap();
        assert_eq!(item.original_path, r"C:\Users\Ana\Downloads\evil.exe");
        assert_eq!(item.vault_name, "0123456789abcdef0123456789abcdef");
        assert_eq!(item.sha256, sha());
        assert_eq!(item.file_size, 68);
        assert_eq!(item.threat_name, "Test.Threat");
        assert_eq!(item.status, QuarantineStatus::Quarantined);

        let events = store.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::Detection);
        assert_eq!(events[0].severity, Severity::High);
        assert_eq!(events[0].action.as_deref(), Some("quarantined"));
        assert_eq!(events[0].threat_name.as_deref(), Some("Test.Threat"));
        // HU-57: the rule's author and link travel with the detection.
        assert_eq!(events[0].rule_author.as_deref(), Some("Ana Analyst"));
        assert_eq!(
            events[0].rule_reference.as_deref(),
            Some("https://example.com/rules/test.yar")
        );
    }

    #[test]
    fn a_file_that_cannot_be_copied_is_left_alone() {
        let vault = Arc::new(FakeVault {
            isolate: Err(VaultError::Changed),
            ..FakeVault::working()
        });
        let store = Arc::new(FakeStore::default());
        let use_case = QuarantineFile::new(vault.clone(), store.clone());

        let result = use_case.execute(request(Path::new(r"C:\data\evil.exe"), &sha()));

        assert_eq!(result, Err(QuarantineError::Vault(VaultError::Changed)));
        assert_eq!(journal(&vault), ["isolate"]);
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn if_the_record_fails_the_copy_is_discarded_and_the_original_stays() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore {
            failing: AtomicBool::new(true),
            ..FakeStore::default()
        });
        let use_case = QuarantineFile::new(vault.clone(), store);

        let result = use_case.execute(request(Path::new(r"C:\data\evil.exe"), &sha()));

        assert!(matches!(result, Err(QuarantineError::Store(_))));
        assert_eq!(journal(&vault), ["isolate", "discard"]);
    }

    #[test]
    fn if_the_original_cannot_be_removed_the_record_is_withdrawn() {
        let failure = VaultError::Io("in use".to_owned());
        let vault = Arc::new(FakeVault {
            removal: Err(failure.clone()),
            ..FakeVault::working()
        });
        let store = Arc::new(FakeStore::default());
        let use_case = QuarantineFile::new(vault.clone(), store.clone());

        let result = use_case.execute(request(Path::new(r"C:\data\evil.exe"), &sha()));

        assert_eq!(result, Err(QuarantineError::Vault(failure)));
        assert!(store.list().unwrap().is_empty());
        let events = store.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].kind, EventKind::Error);
        assert_eq!(events[1].action.as_deref(), Some("quarantine_failed"));
        assert_eq!(events[1].file_path.as_deref(), Some(r"C:\data\evil.exe"));
    }

    #[test]
    fn a_file_in_the_windows_folder_needs_explicit_permission() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let use_case = QuarantineFile::new(vault.clone(), store.clone());
        let path = Path::new(r"C:\Windows\System32\important.dll");
        let hash = sha();

        let refused = use_case.execute(request(path, &hash));
        assert_eq!(refused, Err(QuarantineError::SystemPath));
        assert!(journal(&vault).is_empty());

        let allowed = use_case.execute(QuarantineRequest {
            allow_system_path: true,
            ..request(path, &hash)
        });
        assert!(allowed.is_ok());
    }

    fn quarantined(vault: &Arc<FakeVault>, store: &Arc<FakeStore>) -> QuarantineId {
        let id = QuarantineFile::new(vault.clone(), store.clone())
            .execute(request(Path::new(r"C:\data\evil.exe"), &sha()))
            .unwrap();
        vault.journal.lock().unwrap().clear();
        id
    }

    #[test]
    fn deleting_removes_the_copy_and_marks_the_item() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let id = quarantined(&vault, &store);
        let use_case = DeleteQuarantined::new(vault.clone(), store.clone());
        let later = Timestamp::from_unix_seconds(now().unix_seconds() + 60);

        let item = use_case.execute(id, Some("S-1-5-18"), later).unwrap();

        assert_eq!(journal(&vault), ["delete 0123456789abcdef0123456789abcdef"]);
        assert_eq!(item.status, QuarantineStatus::Deleted);
        assert_eq!(item.resolved_at, Some(later));
        assert_eq!(store.get(id).unwrap().unwrap(), item);

        let events = store.events.lock().unwrap();
        let last = events.last().unwrap();
        assert_eq!(last.kind, EventKind::Detection);
        assert_eq!(last.severity, Severity::Info);
        assert_eq!(last.action.as_deref(), Some("deleted"));
        assert_eq!(last.actor.as_deref(), Some("S-1-5-18"));
    }

    #[test]
    fn an_item_cannot_be_deleted_twice() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let id = quarantined(&vault, &store);
        let use_case = DeleteQuarantined::new(vault.clone(), store);
        use_case.execute(id, None, now()).unwrap();
        vault.journal.lock().unwrap().clear();

        let again = use_case.execute(id, None, now());

        assert_eq!(
            again,
            Err(DeleteQuarantinedError::NotInQuarantine(
                QuarantineStatus::Deleted
            ))
        );
        assert!(journal(&vault).is_empty());
    }

    #[test]
    fn deleting_an_unknown_item_is_an_error() {
        let vault = Arc::new(FakeVault::working());
        let use_case = DeleteQuarantined::new(vault, Arc::new(FakeStore::default()));

        let result = use_case.execute(QuarantineId(9), None, now());

        assert_eq!(result, Err(DeleteQuarantinedError::NotFound));
    }

    #[test]
    fn a_copy_already_gone_still_lets_the_item_be_marked_deleted() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let id = quarantined(&vault, &store);
        let vault = Arc::new(FakeVault {
            delete: Err(VaultError::NotFound),
            ..FakeVault::working()
        });

        let item = DeleteQuarantined::new(vault, store)
            .execute(id, None, now())
            .unwrap();

        assert_eq!(item.status, QuarantineStatus::Deleted);
    }

    #[test]
    fn a_vault_failure_keeps_the_item_in_quarantine() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let id = quarantined(&vault, &store);
        let failure = VaultError::Io("locked".to_owned());
        let vault = Arc::new(FakeVault {
            delete: Err(failure.clone()),
            ..FakeVault::working()
        });

        let result = DeleteQuarantined::new(vault, store.clone()).execute(id, None, now());

        assert_eq!(result, Err(DeleteQuarantinedError::Vault(failure)));
        assert_eq!(
            store.get(id).unwrap().unwrap().status,
            QuarantineStatus::Quarantined
        );
    }

    const ADMIN: &str = "S-1-5-21-1-2-3-500";

    fn restore_request(id: QuarantineId, destination: Option<&Path>) -> RestoreRequest<'_> {
        RestoreRequest {
            id,
            destination,
            actor: ADMIN,
            at: now(),
        }
    }

    #[test]
    fn restoring_writes_the_file_records_it_and_removes_the_copy() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let id = quarantined(&vault, &store);

        let restored = RestoreQuarantined::new(vault.clone(), store.clone())
            .execute(restore_request(id, None))
            .unwrap();

        assert_eq!(
            journal(&vault),
            [
                r"restore C:\data\evil.exe",
                "keep",
                "delete 0123456789abcdef0123456789abcdef"
            ]
        );
        assert_eq!(restored.destination, PathBuf::from(r"C:\data\evil.exe"));
        assert!(restored.copy_removed);
        assert_eq!(restored.item.status, QuarantineStatus::Restored);
        assert_eq!(store.get(id).unwrap().unwrap(), restored.item);

        let events = store.events.lock().unwrap();
        let last = events.last().unwrap();
        assert_eq!(last.kind, EventKind::Detection);
        assert_eq!(last.severity, Severity::Warning);
        assert_eq!(last.action.as_deref(), Some("restored"));
        assert_eq!(last.actor.as_deref(), Some(ADMIN));
        assert_eq!(last.details, None);
    }

    #[test]
    fn another_destination_is_recorded_with_the_original_path() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let id = quarantined(&vault, &store);
        let elsewhere = Path::new(r"D:\recuperados\evil.exe");

        RestoreQuarantined::new(vault, store.clone())
            .execute(restore_request(id, Some(elsewhere)))
            .unwrap();

        let events = store.events.lock().unwrap();
        let last = events.last().unwrap();
        assert_eq!(last.file_path.as_deref(), Some(r"D:\recuperados\evil.exe"));
        assert_eq!(
            last.details.as_deref(),
            Some(r"original path: C:\data\evil.exe")
        );
    }

    #[test]
    fn a_refused_destination_changes_nothing() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let id = quarantined(&vault, &store);
        let vault = Arc::new(FakeVault {
            restore: Err(VaultError::UnsafeDestination),
            ..FakeVault::working()
        });
        let events_before = store.events.lock().unwrap().len();

        let result = RestoreQuarantined::new(vault.clone(), store.clone())
            .execute(restore_request(id, None));

        assert_eq!(
            result,
            Err(RestoreQuarantinedError::Vault(
                VaultError::UnsafeDestination
            ))
        );
        assert_eq!(
            store.get(id).unwrap().unwrap().status,
            QuarantineStatus::Quarantined
        );
        assert_eq!(store.events.lock().unwrap().len(), events_before);
        assert_eq!(journal(&vault), [r"restore C:\data\evil.exe"]);
    }

    #[test]
    fn a_damaged_copy_marks_the_item_as_corrupt() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let id = quarantined(&vault, &store);
        let vault = Arc::new(FakeVault {
            restore: Err(VaultError::Corrupt),
            ..FakeVault::working()
        });

        let result =
            RestoreQuarantined::new(vault, store.clone()).execute(restore_request(id, None));

        assert_eq!(
            result,
            Err(RestoreQuarantinedError::Vault(VaultError::Corrupt))
        );
        assert_eq!(
            store.get(id).unwrap().unwrap().status,
            QuarantineStatus::Corrupt
        );
        let events = store.events.lock().unwrap();
        assert_eq!(
            events.last().unwrap().action.as_deref(),
            Some("restore_failed")
        );
    }

    #[test]
    fn if_the_record_fails_the_restored_file_is_removed() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let id = quarantined(&vault, &store);
        store.failing.store(true, Ordering::SeqCst);

        let result = RestoreQuarantined::new(vault.clone(), store.clone())
            .execute(restore_request(id, None));

        assert!(matches!(result, Err(RestoreQuarantinedError::Store(_))));
        assert_eq!(journal(&vault), [r"restore C:\data\evil.exe", "undo"]);
        assert_eq!(
            store.get(id).unwrap().unwrap().status,
            QuarantineStatus::Quarantined
        );
    }

    #[test]
    fn an_item_already_restored_or_deleted_is_refused() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let id = quarantined(&vault, &store);
        let use_case = RestoreQuarantined::new(vault.clone(), store);
        use_case.execute(restore_request(id, None)).unwrap();
        vault.journal.lock().unwrap().clear();

        let again = use_case.execute(restore_request(id, None));
        let unknown = use_case.execute(restore_request(QuarantineId(99), None));

        assert_eq!(
            again,
            Err(RestoreQuarantinedError::NotInQuarantine(
                QuarantineStatus::Restored
            ))
        );
        assert_eq!(unknown, Err(RestoreQuarantinedError::NotFound));
        assert!(journal(&vault).is_empty());
    }

    #[test]
    fn a_copy_that_cannot_be_removed_is_reported() {
        let vault = Arc::new(FakeVault::working());
        let store = Arc::new(FakeStore::default());
        let id = quarantined(&vault, &store);
        let vault = Arc::new(FakeVault {
            delete: Err(VaultError::Io("locked".to_owned())),
            ..FakeVault::working()
        });

        let restored = RestoreQuarantined::new(vault, store)
            .execute(restore_request(id, None))
            .unwrap();

        assert!(!restored.copy_removed);
        assert_eq!(restored.item.status, QuarantineStatus::Restored);
    }
}
