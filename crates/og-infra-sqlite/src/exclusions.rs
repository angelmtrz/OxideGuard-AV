use og_domain::{
    EventData, Exclusion, ExclusionId, ExclusionKind, ExclusionListing, ExclusionStore,
    NewExclusion, StoreError, StoredExclusion, Timestamp,
};
use rusqlite::params;

use crate::events::{insert_event, store_error};
use crate::state::StateDb;

/// A row of the exclusion table, before it is checked.
struct Row {
    id: i64,
    kind: String,
    value: String,
    note: Option<String>,
    created_by: String,
    created_at: String,
}

impl Row {
    /// Returns the exclusion only if the row is exactly what this program
    /// would have written.
    fn validated(self) -> Option<StoredExclusion> {
        let kind = ExclusionKind::parse(&self.kind)?;
        let exclusion = Exclusion::new(kind, &self.value).ok()?;
        // A stored value is already canonical. One that is not was not
        // written through `add`.
        if exclusion.value() != self.value {
            return None;
        }
        Some(StoredExclusion {
            id: ExclusionId(self.id),
            exclusion,
            note: self.note,
            created_by: self.created_by,
            created_at: Timestamp::parse(&self.created_at)?,
        })
    }
}

impl ExclusionStore for StateDb {
    fn add(&self, new: &NewExclusion, audit: &EventData) -> Result<ExclusionId, StoreError> {
        let mut connection = self.lock();
        let transaction = connection.transaction().map_err(store_error)?;

        transaction
            .execute(
                "INSERT INTO exclusion (kind, value, note, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    new.exclusion.kind().as_str(),
                    new.exclusion.value(),
                    new.note,
                    new.created_by,
                    new.created_at.to_string(),
                ],
            )
            .map_err(store_error)?;
        let id = transaction.last_insert_rowid();
        insert_event(&transaction, audit).map_err(store_error)?;

        transaction.commit().map_err(store_error)?;
        Ok(ExclusionId(id))
    }

    fn remove(&self, id: ExclusionId, audit: &EventData) -> Result<bool, StoreError> {
        let mut connection = self.lock();
        let transaction = connection.transaction().map_err(store_error)?;

        let deleted = transaction
            .execute("DELETE FROM exclusion WHERE id = ?1", [id.0])
            .map_err(store_error)?;
        if deleted == 0 {
            return Ok(false);
        }
        insert_event(&transaction, audit).map_err(store_error)?;

        transaction.commit().map_err(store_error)?;
        Ok(true)
    }

    fn list(&self) -> Result<ExclusionListing, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(
                "SELECT id, kind, value, note, created_by, created_at
                 FROM exclusion ORDER BY id",
            )
            .map_err(store_error)?;
        let rows = statement
            .query_map([], |row| {
                Ok(Row {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    value: row.get(2)?,
                    note: row.get(3)?,
                    created_by: row.get(4)?,
                    created_at: row.get(5)?,
                })
            })
            .map_err(store_error)?;

        let mut listing = ExclusionListing::default();
        for row in rows {
            match row.map_err(store_error)?.validated() {
                Some(exclusion) => listing.exclusions.push(exclusion),
                None => listing.rejected += 1,
            }
        }
        Ok(listing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;
    use og_domain::{EventFilter, EventKind, EventLog, Severity};

    const ADMIN: &str = "S-1-5-21-1-2-3-1001";

    fn open(dir: &TestDir) -> StateDb {
        StateDb::open(&dir.path().join("state.db")).unwrap()
    }

    fn now() -> Timestamp {
        Timestamp::parse("2026-11-13T09:30:45Z").unwrap()
    }

    fn new(kind: ExclusionKind, value: &str, note: Option<&str>) -> NewExclusion {
        NewExclusion {
            exclusion: Exclusion::new(kind, value).unwrap(),
            note: note.map(str::to_owned),
            created_by: ADMIN.to_owned(),
            created_at: now(),
        }
    }

    fn audit(action: &str) -> EventData {
        EventData {
            action: Some(action.to_owned()),
            ..EventData::new(now(), EventKind::Config, Severity::Warning)
        }
    }

    fn actions(db: &StateDb) -> Vec<String> {
        let page = db.query(&EventFilter::default(), None, 100).unwrap();
        page.events
            .into_iter()
            .rev()
            .filter_map(|event| event.data.action)
            .collect()
    }

    #[test]
    fn an_added_exclusion_is_listed_with_its_record() {
        let dir = TestDir::new();
        let db = open(&dir);
        let new = new(
            ExclusionKind::Path,
            r"C:\Proyectos\build",
            Some("compilacion"),
        );

        let id = db.add(&new, &audit("exclusion_added")).unwrap();
        let listing = db.list().unwrap();

        assert_eq!(
            listing,
            ExclusionListing {
                exclusions: vec![StoredExclusion {
                    id,
                    exclusion: new.exclusion,
                    note: new.note,
                    created_by: new.created_by,
                    created_at: new.created_at,
                }],
                rejected: 0,
            }
        );
        assert_eq!(actions(&db), ["exclusion_added"]);
    }

    #[test]
    fn exclusions_of_every_kind_survive_reopening() {
        let dir = TestDir::new();
        let values = [
            (ExclusionKind::Path, r"C:\Proyectos\build"),
            (ExclusionKind::Extension, "log"),
            (ExclusionKind::Process, r"C:\tools\compilador.exe"),
            (
                ExclusionKind::Hash,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
        ];
        {
            let db = open(&dir);
            for (kind, value) in values {
                db.add(&new(kind, value, None), &audit("exclusion_added"))
                    .unwrap();
            }
        }

        let listing = open(&dir).list().unwrap();

        let stored: Vec<(ExclusionKind, &str)> = listing
            .exclusions
            .iter()
            .map(|stored| (stored.exclusion.kind(), stored.exclusion.value()))
            .collect();
        assert_eq!(stored, values);
    }

    #[test]
    fn a_duplicate_is_refused_and_records_no_event() {
        let dir = TestDir::new();
        let db = open(&dir);
        let new = new(ExclusionKind::Extension, "log", None);
        db.add(&new, &audit("exclusion_added")).unwrap();

        let second = db.add(&new, &audit("exclusion_added"));

        assert!(second.is_err());
        assert_eq!(db.list().unwrap().exclusions.len(), 1);
        assert_eq!(actions(&db), ["exclusion_added"]);
    }

    #[test]
    fn removing_deletes_the_exclusion_and_records_the_event() {
        let dir = TestDir::new();
        let db = open(&dir);
        let id = db
            .add(
                &new(ExclusionKind::Extension, "log", None),
                &audit("exclusion_added"),
            )
            .unwrap();

        let removed = db.remove(id, &audit("exclusion_removed")).unwrap();

        assert!(removed);
        assert!(db.list().unwrap().exclusions.is_empty());
        assert_eq!(actions(&db), ["exclusion_added", "exclusion_removed"]);
    }

    #[test]
    fn removing_an_unknown_exclusion_records_nothing() {
        let dir = TestDir::new();
        let db = open(&dir);

        let removed = db
            .remove(ExclusionId(42), &audit("exclusion_removed"))
            .unwrap();

        assert!(!removed);
        assert!(actions(&db).is_empty());
    }

    /// Threat AM-15: someone edits the database to switch the protection
    /// off. Rows that `add` would never have written are not honoured.
    #[test]
    fn rows_planted_in_the_database_are_left_out_and_counted() {
        let dir = TestDir::new();
        let db = open(&dir);
        db.add(
            &new(ExclusionKind::Extension, "log", None),
            &audit("exclusion_added"),
        )
        .unwrap();
        let planted = [
            ("path", r"C:\"),
            ("path", r"C:\Windows"),
            ("extension", "exe"),
            ("path", r"c:\proyectos\build\"),
            ("hash", "abc"),
        ];
        for (kind, value) in planted {
            db.lock()
                .execute(
                    "INSERT INTO exclusion (kind, value, created_by, created_at)
                     VALUES (?1, ?2, 'intruder', '2026-11-13T00:00:00Z')",
                    [kind, value],
                )
                .unwrap();
        }
        db.lock()
            .execute(
                "INSERT INTO exclusion (kind, value, created_by, created_at)
                 VALUES ('extension', 'tmp', 'intruder', 'yesterday')",
                [],
            )
            .unwrap();

        let listing = db.list().unwrap();

        assert_eq!(listing.exclusions.len(), 1);
        assert_eq!(listing.exclusions[0].exclusion.value(), "log");
        assert_eq!(listing.rejected, 6);
    }
}
