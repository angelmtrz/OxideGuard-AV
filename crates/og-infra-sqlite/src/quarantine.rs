use og_domain::{
    EventData, NewQuarantineItem, QuarantineId, QuarantineItem, QuarantineStatus, QuarantineStore,
    StoreError, Timestamp,
};
use rusqlite::{OptionalExtension, Row, params};

use crate::events::{insert_event, invalid, sha256, store_error, timestamp};
use crate::state::StateDb;

const COLUMNS: &str = "id, original_path, vault_name, sha256, file_size, threat_name, status, \
                       quarantined_at, resolved_at";

fn item(row: &Row<'_>) -> rusqlite::Result<QuarantineItem> {
    let status: String = row.get(6)?;
    let file_size: i64 = row.get(4)?;
    let resolved_at: Option<String> = row.get(8)?;

    Ok(QuarantineItem {
        id: QuarantineId(row.get(0)?),
        original_path: row.get(1)?,
        vault_name: row.get(2)?,
        sha256: sha256(row.get(3)?).ok_or_else(|| invalid("invalid hash".to_owned()))?,
        file_size: file_size.cast_unsigned(),
        threat_name: row.get(5)?,
        status: QuarantineStatus::parse(&status)
            .ok_or_else(|| invalid(format!("invalid quarantine status: {status}")))?,
        quarantined_at: timestamp(&row.get::<_, String>(7)?)?,
        resolved_at: resolved_at.as_deref().map(timestamp).transpose()?,
    })
}

impl QuarantineStore for StateDb {
    fn add(&self, item: &NewQuarantineItem, event: &EventData) -> Result<QuarantineId, StoreError> {
        let mut connection = self.lock();
        let transaction = connection.transaction().map_err(store_error)?;

        let event_id = insert_event(&transaction, event).map_err(store_error)?;
        transaction
            .execute(
                "INSERT INTO quarantine_item
                 (event_id, original_path, vault_name, sha256, file_size, threat_name,
                  quarantined_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    event_id,
                    item.original_path,
                    item.vault_name,
                    item.sha256.as_bytes(),
                    item.file_size.cast_signed(),
                    item.threat_name,
                    item.quarantined_at.to_string(),
                ],
            )
            .map_err(store_error)?;
        let id = transaction.last_insert_rowid();

        transaction.commit().map_err(store_error)?;
        Ok(QuarantineId(id))
    }

    fn abandon(&self, id: QuarantineId, event: &EventData) -> Result<bool, StoreError> {
        let mut connection = self.lock();
        let transaction = connection.transaction().map_err(store_error)?;

        let deleted = transaction
            .execute("DELETE FROM quarantine_item WHERE id = ?1", [id.0])
            .map_err(store_error)?;
        // Recorded even if the item was not there: the failure it tells
        // about happened either way.
        insert_event(&transaction, event).map_err(store_error)?;

        transaction.commit().map_err(store_error)?;
        Ok(deleted > 0)
    }

    fn resolve(
        &self,
        id: QuarantineId,
        status: QuarantineStatus,
        at: Timestamp,
        event: &EventData,
    ) -> Result<bool, StoreError> {
        let mut connection = self.lock();
        let transaction = connection.transaction().map_err(store_error)?;

        let updated = transaction
            .execute(
                "UPDATE quarantine_item SET status = ?1, resolved_at = ?2
                 WHERE id = ?3 AND status = 'quarantined'",
                params![status.as_str(), at.to_string(), id.0],
            )
            .map_err(store_error)?;
        if updated == 0 {
            return Ok(false);
        }
        insert_event(&transaction, event).map_err(store_error)?;

        transaction.commit().map_err(store_error)?;
        Ok(true)
    }

    fn get(&self, id: QuarantineId) -> Result<Option<QuarantineItem>, StoreError> {
        self.lock()
            .query_row(
                &format!("SELECT {COLUMNS} FROM quarantine_item WHERE id = ?1"),
                [id.0],
                item,
            )
            .optional()
            .map_err(store_error)
    }

    fn list(&self) -> Result<Vec<QuarantineItem>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(&format!(
                "SELECT {COLUMNS} FROM quarantine_item ORDER BY id DESC"
            ))
            .map_err(store_error)?;
        statement
            .query_map([], item)
            .map_err(store_error)?
            .collect::<rusqlite::Result<Vec<QuarantineItem>>>()
            .map_err(store_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;
    use og_domain::{EventFilter, EventKind, EventLog, Severity, Sha256};

    fn open(dir: &TestDir) -> StateDb {
        StateDb::open(&dir.path().join("state.db")).unwrap()
    }

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).unwrap()
    }

    fn new(vault_name: &str) -> NewQuarantineItem {
        NewQuarantineItem {
            original_path: r"C:\Users\Ana\Downloads\evil.exe".to_owned(),
            vault_name: vault_name.to_owned(),
            sha256: Sha256::from_bytes([9; 32]),
            // Above i64::MAX, to check that unsigned values survive storage.
            file_size: u64::MAX - 1,
            threat_name: "Test.Threat".to_owned(),
            quarantined_at: at("2026-11-13T09:30:45Z"),
        }
    }

    fn event(action: &str) -> EventData {
        EventData {
            action: Some(action.to_owned()),
            ..EventData::new(
                at("2026-11-13T09:30:45Z"),
                EventKind::Detection,
                Severity::High,
            )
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
    fn an_added_item_is_read_back_in_quarantine() {
        let dir = TestDir::new();
        let db = open(&dir);
        let new = new("aa");

        let id = db.add(&new, &event("quarantined")).unwrap();

        assert_eq!(
            db.get(id).unwrap(),
            Some(QuarantineItem {
                id,
                original_path: new.original_path,
                vault_name: new.vault_name,
                sha256: new.sha256,
                file_size: new.file_size,
                threat_name: new.threat_name,
                status: QuarantineStatus::Quarantined,
                quarantined_at: new.quarantined_at,
                resolved_at: None,
            })
        );
        assert_eq!(actions(&db), ["quarantined"]);
    }

    #[test]
    fn the_item_is_linked_to_its_detection_event() {
        let dir = TestDir::new();
        let db = open(&dir);
        db.record(&event("earlier")).unwrap();

        let id = db.add(&new("aa"), &event("quarantined")).unwrap();

        let action: String = db
            .lock()
            .query_row(
                "SELECT e.action_taken FROM quarantine_item q
                 JOIN event_log e ON e.id = q.event_id WHERE q.id = ?1",
                [id.0],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(action, "quarantined");
    }

    #[test]
    fn items_are_listed_newest_first_and_survive_reopening() {
        let dir = TestDir::new();
        let (first, second) = {
            let db = open(&dir);
            (
                db.add(&new("aa"), &event("quarantined")).unwrap(),
                db.add(&new("bb"), &event("quarantined")).unwrap(),
            )
        };

        let items = open(&dir).list().unwrap();

        let ids: Vec<QuarantineId> = items.iter().map(|item| item.id).collect();
        assert_eq!(ids, [second, first]);
    }

    #[test]
    fn a_vault_name_cannot_be_used_twice_and_nothing_is_recorded() {
        let dir = TestDir::new();
        let db = open(&dir);
        db.add(&new("aa"), &event("quarantined")).unwrap();

        let second = db.add(&new("aa"), &event("quarantined"));

        assert!(second.is_err());
        assert_eq!(db.list().unwrap().len(), 1);
        assert_eq!(actions(&db), ["quarantined"]);
    }

    #[test]
    fn resolving_changes_the_status_once() {
        let dir = TestDir::new();
        let db = open(&dir);
        let id = db.add(&new("aa"), &event("quarantined")).unwrap();
        let later = at("2026-11-14T00:00:00Z");

        let first = db
            .resolve(id, QuarantineStatus::Deleted, later, &event("deleted"))
            .unwrap();
        let second = db
            .resolve(id, QuarantineStatus::Restored, later, &event("restored"))
            .unwrap();

        assert!(first);
        assert!(!second);
        let item = db.get(id).unwrap().unwrap();
        assert_eq!(item.status, QuarantineStatus::Deleted);
        assert_eq!(item.resolved_at, Some(later));
        assert_eq!(actions(&db), ["quarantined", "deleted"]);
    }

    #[test]
    fn resolving_an_unknown_item_records_nothing() {
        let dir = TestDir::new();
        let db = open(&dir);

        let resolved = db
            .resolve(
                QuarantineId(5),
                QuarantineStatus::Deleted,
                at("2026-11-14"),
                &event("deleted"),
            )
            .unwrap();

        assert!(!resolved);
        assert!(actions(&db).is_empty());
    }

    #[test]
    fn abandoning_forgets_the_item_but_keeps_the_history() {
        let dir = TestDir::new();
        let db = open(&dir);
        let id = db.add(&new("aa"), &event("quarantined")).unwrap();

        let abandoned = db.abandon(id, &event("quarantine_failed")).unwrap();

        assert!(abandoned);
        assert_eq!(db.get(id).unwrap(), None);
        assert_eq!(actions(&db), ["quarantined", "quarantine_failed"]);
    }

    #[test]
    fn an_unknown_item_is_none() {
        let dir = TestDir::new();

        assert_eq!(open(&dir).get(QuarantineId(1)).unwrap(), None);
    }
}
