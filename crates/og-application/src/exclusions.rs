use std::error::Error;
use std::fmt;
use std::sync::{Arc, RwLock};

use og_domain::{
    EventData, EventKind, Exclusion, ExclusionError, ExclusionId, ExclusionKind, ExclusionListing,
    ExclusionSet, ExclusionStore, NewExclusion, Severity, StoreError, StoredExclusion, Timestamp,
};

/// The exclusions in force, shared between whoever changes them and whoever
/// scans. Cloning gives another handle to the same exclusions.
#[derive(Clone, Default)]
pub struct SharedExclusions(Arc<RwLock<Arc<ExclusionSet>>>);

impl SharedExclusions {
    /// The exclusions in force right now.
    pub fn current(&self) -> Arc<ExclusionSet> {
        // A poisoned lock only means another thread panicked while holding
        // it; the set it protects is replaced whole, so it is still valid.
        self.0
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn replace(&self, set: ExclusionSet) {
        *self
            .0
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(set);
    }
}

/// Why an exclusion could not be added or removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManageExclusionsError {
    /// The value is not valid, or covers too much.
    Rejected(ExclusionError),
    /// The same exclusion already exists.
    Duplicate(ExclusionId),
    /// There is no exclusion with that identifier.
    NotFound,
    Store(StoreError),
}

impl fmt::Display for ManageExclusionsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManageExclusionsError::Rejected(error) => error.fmt(f),
            ManageExclusionsError::Duplicate(id) => {
                write!(f, "the exclusion already exists with id {}", id.0)
            }
            ManageExclusionsError::NotFound => f.write_str("no such exclusion"),
            ManageExclusionsError::Store(error) => error.fmt(f),
        }
    }
}

impl Error for ManageExclusionsError {}

impl From<StoreError> for ManageExclusionsError {
    fn from(error: StoreError) -> Self {
        ManageExclusionsError::Store(error)
    }
}

/// Use case: add, remove and list exclusions (RF-08, CU-05).
///
/// Every change is recorded in the event history and applies at once to the
/// scans that share the same [`SharedExclusions`]. Checking that the caller
/// is an administrator is the job of whoever receives the request.
pub struct ManageExclusions {
    store: Arc<dyn ExclusionStore>,
    active: SharedExclusions,
}

impl ManageExclusions {
    /// Loads the stored exclusions and puts them in force.
    pub fn new(
        store: Arc<dyn ExclusionStore>,
        active: SharedExclusions,
    ) -> Result<Self, StoreError> {
        let use_case = Self { store, active };
        use_case.list()?;
        Ok(use_case)
    }

    /// Returns the stored exclusions and puts exactly those in force.
    pub fn list(&self) -> Result<ExclusionListing, StoreError> {
        let listing = self.store.list()?;
        self.active.replace(ExclusionSet::new(
            listing.exclusions.iter().map(|stored| &stored.exclusion),
        ));
        Ok(listing)
    }

    /// Adds an exclusion. `actor` identifies the administrator who asked.
    pub fn add(
        &self,
        kind: ExclusionKind,
        value: &str,
        note: Option<&str>,
        actor: &str,
        at: Timestamp,
    ) -> Result<StoredExclusion, ManageExclusionsError> {
        let exclusion = Exclusion::new(kind, value).map_err(ManageExclusionsError::Rejected)?;

        let existing = self.store.list()?.exclusions;
        if let Some(same) = existing
            .iter()
            .find(|stored| stored.exclusion.is_equivalent_to(&exclusion))
        {
            return Err(ManageExclusionsError::Duplicate(same.id));
        }

        let note = note
            .map(str::trim)
            .filter(|note| !note.is_empty())
            .map(str::to_owned);
        let new = NewExclusion {
            exclusion,
            note,
            created_by: actor.to_owned(),
            created_at: at,
        };
        let audit = audit_event("exclusion_added", &new.exclusion, actor, at);
        let id = self.store.add(&new, &audit)?;
        self.list()?;

        Ok(StoredExclusion {
            id,
            exclusion: new.exclusion,
            note: new.note,
            created_by: new.created_by,
            created_at: new.created_at,
        })
    }

    /// Removes an exclusion. Files it covered are scanned again from now on.
    pub fn remove(
        &self,
        id: ExclusionId,
        actor: &str,
        at: Timestamp,
    ) -> Result<StoredExclusion, ManageExclusionsError> {
        let stored = self
            .store
            .list()?
            .exclusions
            .into_iter()
            .find(|stored| stored.id == id)
            .ok_or(ManageExclusionsError::NotFound)?;

        let audit = audit_event("exclusion_removed", &stored.exclusion, actor, at);
        if !self.store.remove(id, &audit)? {
            return Err(ManageExclusionsError::NotFound);
        }
        self.list()?;
        Ok(stored)
    }
}

/// An exclusion weakens the protection, so its changes are warnings.
fn audit_event(action: &str, exclusion: &Exclusion, actor: &str, at: Timestamp) -> EventData {
    EventData {
        actor: Some(actor.to_owned()),
        action: Some(action.to_owned()),
        details: Some(format!(
            "{}: {}",
            exclusion.kind().as_str(),
            exclusion.value()
        )),
        ..EventData::new(at, EventKind::Config, Severity::Warning)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::Mutex;

    /// Store kept in memory. It keeps the audit events it was given.
    #[derive(Default)]
    struct FakeStore {
        rows: Mutex<Vec<StoredExclusion>>,
        events: Mutex<Vec<EventData>>,
        failing: bool,
    }

    impl ExclusionStore for FakeStore {
        fn add(&self, new: &NewExclusion, audit: &EventData) -> Result<ExclusionId, StoreError> {
            if self.failing {
                return Err(StoreError("broken".to_owned()));
            }
            let mut rows = self.rows.lock().unwrap();
            let id = ExclusionId(rows.last().map_or(1, |last| last.id.0 + 1));
            rows.push(StoredExclusion {
                id,
                exclusion: new.exclusion.clone(),
                note: new.note.clone(),
                created_by: new.created_by.clone(),
                created_at: new.created_at,
            });
            self.events.lock().unwrap().push(audit.clone());
            Ok(id)
        }

        fn remove(&self, id: ExclusionId, audit: &EventData) -> Result<bool, StoreError> {
            let mut rows = self.rows.lock().unwrap();
            let before = rows.len();
            rows.retain(|row| row.id != id);
            if rows.len() == before {
                return Ok(false);
            }
            self.events.lock().unwrap().push(audit.clone());
            Ok(true)
        }

        fn list(&self) -> Result<ExclusionListing, StoreError> {
            Ok(ExclusionListing {
                exclusions: self.rows.lock().unwrap().clone(),
                rejected: 0,
            })
        }
    }

    const ADMIN: &str = "S-1-5-21-1-2-3-1001";

    fn now() -> Timestamp {
        Timestamp::from_unix_seconds(1_794_562_245)
    }

    fn use_case(store: Arc<FakeStore>) -> (ManageExclusions, SharedExclusions) {
        let active = SharedExclusions::default();
        let use_case = ManageExclusions::new(store, active.clone()).unwrap();
        (use_case, active)
    }

    #[test]
    fn an_added_exclusion_is_stored_audited_and_in_force_at_once() {
        let store = Arc::new(FakeStore::default());
        let (use_case, active) = use_case(store.clone());
        let file = Path::new(r"C:\Proyectos\build\a.obj");
        assert_eq!(active.current().excludes_file(file), None);

        let stored = use_case
            .add(
                ExclusionKind::Path,
                r"c:\Proyectos\build\",
                Some("  compilacion  "),
                ADMIN,
                now(),
            )
            .unwrap();

        assert_eq!(stored.exclusion.value(), r"C:\Proyectos\build");
        assert_eq!(stored.note.as_deref(), Some("compilacion"));
        assert_eq!(stored.created_by, ADMIN);
        assert_eq!(
            active.current().excludes_file(file),
            Some(ExclusionKind::Path)
        );

        let events = store.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::Config);
        assert_eq!(events[0].severity, Severity::Warning);
        assert_eq!(events[0].action.as_deref(), Some("exclusion_added"));
        assert_eq!(events[0].actor.as_deref(), Some(ADMIN));
        assert_eq!(
            events[0].details.as_deref(),
            Some(r"path: C:\Proyectos\build")
        );
    }

    #[test]
    fn stored_exclusions_are_in_force_from_the_start() {
        let store = Arc::new(FakeStore::default());
        use_case(store.clone())
            .0
            .add(ExclusionKind::Extension, "log", None, ADMIN, now())
            .unwrap();

        let (_, active) = use_case(store);

        assert_eq!(
            active.current().excludes_file(Path::new(r"C:\datos\a.log")),
            Some(ExclusionKind::Extension)
        );
    }

    #[test]
    fn a_value_that_is_too_broad_is_rejected_and_nothing_is_recorded() {
        let store = Arc::new(FakeStore::default());
        let (use_case, active) = use_case(store.clone());

        let result = use_case.add(ExclusionKind::Path, r"C:\", None, ADMIN, now());

        assert!(matches!(
            result,
            Err(ManageExclusionsError::Rejected(ExclusionError::TooBroad(_)))
        ));
        assert!(store.rows.lock().unwrap().is_empty());
        assert!(store.events.lock().unwrap().is_empty());
        assert!(active.current().is_empty());
    }

    #[test]
    fn the_same_exclusion_cannot_be_added_twice() {
        let store = Arc::new(FakeStore::default());
        let (use_case, _) = use_case(store.clone());
        let first = use_case
            .add(
                ExclusionKind::Path,
                r"C:\Proyectos\Build",
                None,
                ADMIN,
                now(),
            )
            .unwrap();

        let second = use_case.add(
            ExclusionKind::Path,
            r"c:\proyectos\build",
            None,
            ADMIN,
            now(),
        );

        assert_eq!(second, Err(ManageExclusionsError::Duplicate(first.id)));
        assert_eq!(store.events.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_removed_exclusion_stops_applying_and_is_audited() {
        let store = Arc::new(FakeStore::default());
        let (use_case, active) = use_case(store.clone());
        let stored = use_case
            .add(ExclusionKind::Extension, "log", None, ADMIN, now())
            .unwrap();

        let removed = use_case.remove(stored.id, ADMIN, now()).unwrap();

        assert_eq!(removed, stored);
        assert!(active.current().is_empty());
        let events = store.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].action.as_deref(), Some("exclusion_removed"));
        assert_eq!(events[1].details.as_deref(), Some("extension: log"));
    }

    #[test]
    fn removing_an_unknown_exclusion_is_an_error() {
        let store = Arc::new(FakeStore::default());
        let (use_case, _) = use_case(store.clone());

        let result = use_case.remove(ExclusionId(7), ADMIN, now());

        assert_eq!(result, Err(ManageExclusionsError::NotFound));
        assert!(store.events.lock().unwrap().is_empty());
    }

    #[test]
    fn a_store_failure_leaves_the_exclusions_in_force_unchanged() {
        let store = Arc::new(FakeStore {
            failing: true,
            ..FakeStore::default()
        });
        let (use_case, active) = use_case(store);

        let result = use_case.add(ExclusionKind::Extension, "log", None, ADMIN, now());

        assert!(matches!(result, Err(ManageExclusionsError::Store(_))));
        assert!(active.current().is_empty());
    }
}
