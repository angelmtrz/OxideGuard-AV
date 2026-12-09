use std::path::Path;
use std::sync::Mutex;

use rusqlite::Connection;

use crate::connection::{self, DbError, Durability};

/// Schema of `state.db`. See `docs/02-arquitectura.md` for the data model.
///
/// Dates are UTC in ISO 8601. Hashes are 32-byte blobs.
const MIGRATIONS: &[&str] = &[
    // Version 1: initial schema.
    "
    CREATE TABLE signature_version (
        id             INTEGER PRIMARY KEY,
        version        INTEGER NOT NULL UNIQUE,
        package_sha256 BLOB    NOT NULL,
        rules_count    INTEGER NOT NULL,
        published_at   TEXT    NOT NULL,
        installed_at   TEXT    NOT NULL,
        is_active      INTEGER NOT NULL DEFAULT 0 CHECK (is_active IN (0, 1))
    );
    -- At most one signature version is active.
    CREATE UNIQUE INDEX signature_version_active
        ON signature_version (is_active) WHERE is_active = 1;

    CREATE TABLE scan_job (
        id            INTEGER PRIMARY KEY,
        kind          TEXT    NOT NULL CHECK (kind IN ('quick', 'full', 'custom')),
        target        TEXT,
        status        TEXT    NOT NULL
                      CHECK (status IN ('running', 'paused', 'done', 'cancelled', 'failed')),
        files_scanned INTEGER NOT NULL DEFAULT 0,
        files_skipped INTEGER NOT NULL DEFAULT 0,
        threats_found INTEGER NOT NULL DEFAULT 0,
        started_at    TEXT    NOT NULL,
        finished_at   TEXT
    );

    CREATE TABLE event_log (
        id           INTEGER PRIMARY KEY,
        scan_job_id  INTEGER REFERENCES scan_job (id) ON DELETE SET NULL,
        occurred_at  TEXT    NOT NULL,
        kind         TEXT    NOT NULL
                     CHECK (kind IN ('detection', 'scan', 'update', 'config', 'license', 'error')),
        severity     TEXT    NOT NULL CHECK (severity IN ('info', 'warning', 'high')),
        file_path    TEXT,
        sha256       BLOB,
        threat_name  TEXT,
        process_path TEXT,
        pid          INTEGER,
        user_sid     TEXT,
        action_taken TEXT,
        details_json TEXT
    );
    CREATE INDEX event_log_occurred_at ON event_log (occurred_at);

    CREATE TABLE quarantine_item (
        id                   INTEGER PRIMARY KEY,
        event_id             INTEGER REFERENCES event_log (id) ON DELETE SET NULL,
        signature_version_id INTEGER REFERENCES signature_version (id) ON DELETE SET NULL,
        original_path        TEXT    NOT NULL,
        vault_name           TEXT    NOT NULL UNIQUE,
        sha256               BLOB    NOT NULL,
        file_size            INTEGER NOT NULL,
        threat_name          TEXT    NOT NULL,
        status               TEXT    NOT NULL DEFAULT 'quarantined'
                             CHECK (status IN ('quarantined', 'restored', 'deleted', 'corrupt')),
        quarantined_at       TEXT    NOT NULL,
        resolved_at          TEXT
    );

    CREATE TABLE exclusion (
        id         INTEGER PRIMARY KEY,
        kind       TEXT NOT NULL CHECK (kind IN ('path', 'extension', 'process', 'hash')),
        value      TEXT NOT NULL,
        note       TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE (kind, value)
    );

    CREATE TABLE license (
        id           INTEGER PRIMARY KEY,
        license_id   TEXT NOT NULL UNIQUE,
        edition      TEXT NOT NULL,
        features     TEXT NOT NULL,
        token        TEXT NOT NULL,
        issued_at    TEXT NOT NULL,
        expires_at   TEXT NOT NULL,
        activated_at TEXT NOT NULL,
        status       TEXT NOT NULL CHECK (status IN ('active', 'expired', 'revoked'))
    );

    CREATE TABLE setting (
        key        TEXT PRIMARY KEY,
        value      TEXT NOT NULL,
        updated_at TEXT NOT NULL
    ) WITHOUT ROWID;
    ",
    // Version 2: event details are free text, not JSON.
    "ALTER TABLE event_log RENAME COLUMN details_json TO details;",
    // Version 3: author and link of the rule behind a detection (HU-57).
    "ALTER TABLE event_log ADD COLUMN rule_author TEXT;
     ALTER TABLE event_log ADD COLUMN rule_reference TEXT;",
    // Version 4: no paid edition any more, so no licence to keep. The event
    // kind 'license' stays allowed by the old CHECK but is never written.
    "DROP TABLE license;",
];

/// The durable database: quarantine, events, exclusions, settings.
///
/// It implements the domain ports for the event history, the exclusions and
/// the quarantine record. They share one connection, which is what lets a
/// change and its event be written in a single transaction.
pub struct StateDb {
    connection: Mutex<Connection>,
}

impl StateDb {
    /// Opens `state.db`, creating it if it does not exist.
    ///
    /// A corrupt file is an error and is left untouched: it holds data that
    /// cannot be rebuilt, so replacing it is not this function's decision.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        let connection = connection::open(path, Durability::Full, MIGRATIONS)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    /// Schema version of the open database.
    pub fn schema_version(&self) -> Result<u32, DbError> {
        connection::schema_version(&self.lock())
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        // A poisoned lock only means another thread panicked while holding
        // it; the connection itself is still usable.
        self.connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;
    use std::fs;

    fn tables(db: &StateDb) -> Vec<String> {
        let connection = db.lock();
        let mut statement = connection
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn a_new_database_gets_the_latest_schema() {
        let dir = TestDir::new();

        let db = StateDb::open(&dir.path().join("state.db")).unwrap();

        assert_eq!(db.schema_version().unwrap(), MIGRATIONS.len() as u32);
        assert_eq!(
            tables(&db),
            [
                "event_log",
                "exclusion",
                "quarantine_item",
                "scan_job",
                "setting",
                "signature_version",
            ]
        );
    }

    #[test]
    fn reopening_keeps_the_data_and_the_schema() {
        let dir = TestDir::new();
        let path = dir.path().join("state.db");
        {
            let db = StateDb::open(&path).unwrap();
            db.lock()
                .execute(
                    "INSERT INTO setting (key, value, updated_at) VALUES ('k', 'v', 'now')",
                    [],
                )
                .unwrap();
        }

        let db = StateDb::open(&path).unwrap();

        let value: String = db
            .lock()
            .query_row("SELECT value FROM setting WHERE key = 'k'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(value, "v");
        assert_eq!(db.schema_version().unwrap(), MIGRATIONS.len() as u32);
    }

    #[test]
    fn only_one_signature_version_can_be_active() {
        let dir = TestDir::new();
        let db = StateDb::open(&dir.path().join("state.db")).unwrap();
        let insert = "INSERT INTO signature_version
            (version, package_sha256, rules_count, published_at, installed_at, is_active)
            VALUES (?1, x'00', 1, 'now', 'now', 1)";

        db.lock().execute(insert, [1]).unwrap();
        let second = db.lock().execute(insert, [2]);

        assert!(second.is_err());
    }

    #[test]
    fn invalid_values_are_rejected_by_the_schema() {
        let dir = TestDir::new();
        let db = StateDb::open(&dir.path().join("state.db")).unwrap();

        let result = db.lock().execute(
            "INSERT INTO exclusion (kind, value, created_by, created_at)
             VALUES ('everything', 'x', 'sid', 'now')",
            [],
        );

        assert!(result.is_err());
    }

    #[test]
    fn a_corrupt_file_is_an_error_and_is_left_untouched() {
        let dir = TestDir::new();
        let path = dir.path().join("state.db");
        let garbage = b"this is not a database, it is a damaged file".repeat(100);
        fs::write(&path, &garbage).unwrap();

        let result = StateDb::open(&path).map(|_| ());

        assert!(result.is_err(), "{result:?}");
        assert_eq!(fs::read(&path).unwrap(), garbage);
    }

    #[test]
    fn a_database_from_a_newer_version_is_refused() {
        let dir = TestDir::new();
        let path = dir.path().join("state.db");
        {
            let db = StateDb::open(&path).unwrap();
            db.lock().pragma_update(None, "user_version", 999).unwrap();
        }

        let result = StateDb::open(&path).map(|_| ());

        assert_eq!(
            result,
            Err(DbError::NewerSchema {
                found: 999,
                supported: MIGRATIONS.len() as u32
            })
        );
    }
}
