use og_domain::{EventData, SignatureVersion, SignatureVersionStore, StoreError};
use rusqlite::{OptionalExtension, params};

use crate::events::{insert_event, invalid, sha256, store_error, timestamp};
use crate::state::StateDb;

impl SignatureVersionStore for StateDb {
    fn active(&self) -> Result<Option<SignatureVersion>, StoreError> {
        self.lock()
            .query_row(
                "SELECT version, package_sha256, rules_count, published_at, installed_at
                 FROM signature_version WHERE is_active = 1",
                [],
                |row| {
                    let version: i64 = row.get(0)?;
                    let rules_count: i64 = row.get(2)?;
                    Ok(SignatureVersion {
                        version: u64::try_from(version)
                            .map_err(|_| invalid(format!("invalid version: {version}")))?,
                        package_sha256: sha256(row.get(1)?)
                            .ok_or_else(|| invalid("invalid package hash".to_owned()))?,
                        rules_count: rules_count.cast_unsigned(),
                        published_at: timestamp(&row.get::<_, String>(3)?)?,
                        installed_at: timestamp(&row.get::<_, String>(4)?)?,
                    })
                },
            )
            .optional()
            .map_err(store_error)
    }

    fn activate(&self, version: &SignatureVersion, event: &EventData) -> Result<(), StoreError> {
        let number = i64::try_from(version.version)
            .map_err(|_| StoreError(format!("version {} out of range", version.version)))?;
        let mut connection = self.lock();
        let transaction = connection.transaction().map_err(store_error)?;

        transaction
            .execute(
                "UPDATE signature_version SET is_active = 0 WHERE is_active = 1",
                [],
            )
            .map_err(store_error)?;
        // A row for the same version can only be left over from an attempt
        // that never became active; it is replaced.
        transaction
            .execute(
                "INSERT INTO signature_version
                 (version, package_sha256, rules_count, published_at, installed_at, is_active)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1)
                 ON CONFLICT (version) DO UPDATE SET
                   package_sha256 = excluded.package_sha256,
                   rules_count = excluded.rules_count,
                   published_at = excluded.published_at,
                   installed_at = excluded.installed_at,
                   is_active = 1",
                params![
                    number,
                    version.package_sha256.as_bytes(),
                    version.rules_count.cast_signed(),
                    version.published_at.to_string(),
                    version.installed_at.to_string(),
                ],
            )
            .map_err(store_error)?;
        insert_event(&transaction, event).map_err(store_error)?;

        transaction.commit().map_err(store_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;
    use og_domain::{EventFilter, EventKind, EventLog, Severity, Sha256, Timestamp};

    fn open(dir: &TestDir) -> StateDb {
        StateDb::open(&dir.path().join("state.db")).unwrap()
    }

    fn version(number: u64) -> SignatureVersion {
        SignatureVersion {
            version: number,
            package_sha256: Sha256::from_bytes([number as u8; 32]),
            rules_count: 4_546,
            published_at: Timestamp::parse("2026-11-23T10:00:00Z").unwrap(),
            installed_at: Timestamp::parse("2026-11-23T11:00:00Z").unwrap(),
        }
    }

    fn event() -> EventData {
        EventData {
            action: Some("signatures_updated".to_owned()),
            ..EventData::new(
                Timestamp::parse("2026-11-23T11:00:00Z").unwrap(),
                EventKind::Update,
                Severity::Info,
            )
        }
    }

    #[test]
    fn nothing_is_active_at_first() {
        let dir = TestDir::new();

        assert_eq!(open(&dir).active(), Ok(None));
    }

    #[test]
    fn the_activated_version_is_read_back_with_its_event() {
        let dir = TestDir::new();
        let db = open(&dir);

        db.activate(&version(2_026_112_301), &event()).unwrap();

        assert_eq!(db.active(), Ok(Some(version(2_026_112_301))));
        let page = db.query(&EventFilter::default(), None, 10).unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(
            page.events[0].data.action.as_deref(),
            Some("signatures_updated")
        );
    }

    #[test]
    fn a_new_version_replaces_the_active_one_and_survives_reopening() {
        let dir = TestDir::new();
        {
            let db = open(&dir);
            db.activate(&version(5), &event()).unwrap();
            db.activate(&version(6), &event()).unwrap();
        }

        let db = open(&dir);

        assert_eq!(db.active().unwrap().unwrap().version, 6);
        let rows: i64 = db
            .lock()
            .query_row("SELECT COUNT(*) FROM signature_version", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 2);
    }

    #[test]
    fn a_leftover_row_of_the_same_version_is_replaced() {
        let dir = TestDir::new();
        let db = open(&dir);
        db.activate(&version(5), &event()).unwrap();
        db.lock()
            .execute(
                "INSERT INTO signature_version
                 (version, package_sha256, rules_count, published_at, installed_at, is_active)
                 VALUES (6, x'00', 1, 'old', 'old', 0)",
                [],
            )
            .unwrap();

        db.activate(&version(6), &event()).unwrap();

        assert_eq!(db.active(), Ok(Some(version(6))));
    }
}
