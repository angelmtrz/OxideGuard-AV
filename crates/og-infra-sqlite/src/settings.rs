use og_domain::{EventData, SettingStore, StoreError, Timestamp};
use rusqlite::{OptionalExtension, params};

use crate::events::{insert_event, store_error};
use crate::state::StateDb;

impl SettingStore for StateDb {
    fn setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        self.lock()
            .query_row("SELECT value FROM setting WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .optional()
            .map_err(store_error)
    }

    fn set_setting(
        &self,
        key: &str,
        value: Option<&str>,
        at: Timestamp,
        audit: &EventData,
    ) -> Result<(), StoreError> {
        let mut connection = self.lock();
        let transaction = connection.transaction().map_err(store_error)?;
        match value {
            Some(value) => transaction.execute(UPSERT, params![key, value, at.to_string()]),
            None => transaction.execute("DELETE FROM setting WHERE key = ?1", [key]),
        }
        .map_err(store_error)?;
        insert_event(&transaction, audit).map_err(store_error)?;
        transaction.commit().map_err(store_error)
    }

    fn set_internal_setting(
        &self,
        key: &str,
        value: &str,
        at: Timestamp,
    ) -> Result<(), StoreError> {
        self.lock()
            .execute(UPSERT, params![key, value, at.to_string()])
            .map(|_| ())
            .map_err(store_error)
    }
}

const UPSERT: &str = "INSERT INTO setting (key, value, updated_at) VALUES (?1, ?2, ?3)
                      ON CONFLICT (key) DO UPDATE SET
                        value = excluded.value, updated_at = excluded.updated_at";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;
    use og_domain::{EventFilter, EventKind, EventLog, Severity};

    fn open(dir: &TestDir) -> StateDb {
        StateDb::open(&dir.path().join("state.db")).unwrap()
    }

    fn at() -> Timestamp {
        Timestamp::parse("2026-12-08T10:00:00Z").unwrap()
    }

    fn audit() -> EventData {
        EventData {
            action: Some("setting_changed".to_owned()),
            ..EventData::new(at(), EventKind::Config, Severity::Warning)
        }
    }

    #[test]
    fn a_setting_is_set_replaced_and_removed_with_its_events() {
        let dir = TestDir::new();
        let db = open(&dir);

        assert_eq!(db.setting("update_url"), Ok(None));
        db.set_setting("update_url", Some("https://a.example/x"), at(), &audit())
            .unwrap();
        db.set_setting("update_url", Some("https://b.example/x"), at(), &audit())
            .unwrap();
        assert_eq!(
            db.setting("update_url"),
            Ok(Some("https://b.example/x".to_owned()))
        );
        db.set_setting("update_url", None, at(), &audit()).unwrap();

        assert_eq!(db.setting("update_url"), Ok(None));
        let page = db.query(&EventFilter::default(), None, 10).unwrap();
        assert_eq!(page.total, 3);
    }

    #[test]
    fn an_internal_setting_records_no_event() {
        let dir = TestDir::new();
        let db = open(&dir);

        db.set_internal_setting("usn_cursor:C:", "7:100", at())
            .unwrap();
        db.set_internal_setting("usn_cursor:C:", "7:200", at())
            .unwrap();

        assert_eq!(db.setting("usn_cursor:C:"), Ok(Some("7:200".to_owned())));
        assert_eq!(
            db.query(&EventFilter::default(), None, 10).unwrap().total,
            0
        );
    }

    #[test]
    fn settings_survive_reopening() {
        let dir = TestDir::new();
        open(&dir)
            .set_setting("update_url", Some("https://a.example/x"), at(), &audit())
            .unwrap();

        assert_eq!(
            open(&dir).setting("update_url"),
            Ok(Some("https://a.example/x".to_owned()))
        );
    }
}
