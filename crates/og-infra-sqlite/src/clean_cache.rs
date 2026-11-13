use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use og_domain::{CacheError, CleanCache, FileIdentity, Sha256, SignatureSetId};
use rusqlite::{Connection, OptionalExtension, params};

use crate::connection::{self, DbError, Durability};

/// Schema of `cache.db`.
///
/// One row per file, keyed by volume and file identifier rather than by path,
/// so renaming or moving a file keeps its entry. SQLite integers are signed,
/// so unsigned values are stored with the same bits.
const MIGRATIONS: &[&str] = &[
    // Version 1: initial schema.
    "
    CREATE TABLE clean_cache (
        volume          TEXT    NOT NULL,
        file_id         INTEGER NOT NULL,
        file_size       INTEGER NOT NULL,
        last_write_time INTEGER NOT NULL,
        usn             INTEGER NOT NULL,
        sha256          BLOB    NOT NULL,
        signature_set   BLOB    NOT NULL,
        scanned_at      INTEGER NOT NULL,
        PRIMARY KEY (volume, file_id)
    ) WITHOUT ROWID;
    ",
];

/// The clean-file cache stored in `cache.db` (RF-07).
pub struct SqliteCleanCache {
    connection: Mutex<Connection>,
}

/// Result of opening the cache.
pub struct OpenedCleanCache {
    pub cache: SqliteCleanCache,
    /// True when the existing file could not be used and was replaced by an
    /// empty one. Worth logging: it should be rare.
    pub recreated: bool,
}

impl SqliteCleanCache {
    /// Opens `cache.db`, creating it if it does not exist.
    ///
    /// The cache can always be rebuilt, so a file that is corrupt, unreadable
    /// as a database or from a newer version is deleted and replaced.
    pub fn open(path: &Path) -> Result<OpenedCleanCache, DbError> {
        match connection::open(path, Durability::Off, MIGRATIONS) {
            Ok(connection) => Ok(OpenedCleanCache {
                cache: Self::new(connection),
                recreated: false,
            }),
            Err(_) => {
                remove_database_files(path)?;
                let connection = connection::open(path, Durability::Off, MIGRATIONS)?;
                Ok(OpenedCleanCache {
                    cache: Self::new(connection),
                    recreated: true,
                })
            }
        }
    }

    fn new(connection: Connection) -> Self {
        Self {
            connection: Mutex::new(connection),
        }
    }

    /// Deletes the entries recorded with any other signature set and returns
    /// how many there were. They can never match again, so this only frees
    /// space.
    pub fn purge_stale(&self, current: &SignatureSetId) -> Result<usize, DbError> {
        let deleted = self.lock().execute(
            "DELETE FROM clean_cache WHERE signature_set <> ?1",
            params![current.as_sha256().as_bytes()],
        )?;
        Ok(deleted)
    }

    /// Number of entries.
    pub fn len(&self) -> Result<u64, DbError> {
        let count: i64 = self
            .lock()
            .query_row("SELECT COUNT(*) FROM clean_cache", [], |row| row.get(0))?;
        Ok(count.cast_unsigned())
    }

    pub fn is_empty(&self) -> Result<bool, DbError> {
        Ok(self.len()? == 0)
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        // A poisoned lock only means another thread panicked while holding
        // it; the connection itself is still usable.
        self.connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl CleanCache for SqliteCleanCache {
    fn lookup(
        &self,
        file: &FileIdentity,
        signatures: &SignatureSetId,
    ) -> Result<Option<Sha256>, CacheError> {
        // Every field must match. A row for the same file with any other
        // value belongs to an older version of its content.
        let hash: Option<[u8; 32]> = self
            .lock()
            .query_row(
                "SELECT sha256 FROM clean_cache
                 WHERE volume = ?1 AND file_id = ?2 AND file_size = ?3
                   AND last_write_time = ?4 AND usn = ?5 AND signature_set = ?6",
                params![
                    file.volume,
                    file.file_id.cast_signed(),
                    file.size.cast_signed(),
                    file.last_write_time.cast_signed(),
                    file.usn,
                    signatures.as_sha256().as_bytes(),
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(cache_error)?;

        Ok(hash.map(Sha256::from_bytes))
    }

    fn record_clean(
        &self,
        file: &FileIdentity,
        sha256: &Sha256,
        signatures: &SignatureSetId,
    ) -> Result<(), CacheError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs().cast_signed());

        self.lock()
            .execute(
                "INSERT OR REPLACE INTO clean_cache
                 (volume, file_id, file_size, last_write_time, usn, sha256, signature_set,
                  scanned_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    file.volume,
                    file.file_id.cast_signed(),
                    file.size.cast_signed(),
                    file.last_write_time.cast_signed(),
                    file.usn,
                    sha256.as_bytes(),
                    signatures.as_sha256().as_bytes(),
                    now,
                ],
            )
            .map_err(cache_error)?;
        Ok(())
    }
}

fn cache_error(error: rusqlite::Error) -> CacheError {
    CacheError(error.to_string())
}

/// Deletes a database and the side files SQLite keeps next to it.
fn remove_database_files(path: &Path) -> Result<(), DbError> {
    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        match fs::remove_file(&name) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(DbError::Sqlite(format!(
                    "could not delete the damaged cache: {error}"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn identity() -> FileIdentity {
        FileIdentity {
            volume: "7b1c3f52-0000-0000-0000-100000000000".to_owned(),
            // Above i64::MAX, to check that unsigned values survive storage.
            file_id: u64::MAX - 5,
            size: 1024,
            last_write_time: 134_000_000_000_000_000,
            usn: 987_654_321,
        }
    }

    fn signatures(byte: u8) -> SignatureSetId {
        SignatureSetId::new(Sha256::from_bytes([byte; 32]))
    }

    fn sha(hex: &str) -> Sha256 {
        Sha256::from_hex(hex).unwrap()
    }

    fn open(dir: &TestDir) -> SqliteCleanCache {
        SqliteCleanCache::open(&dir.path().join("cache.db"))
            .unwrap()
            .cache
    }

    #[test]
    fn an_unknown_file_is_a_miss() {
        let dir = TestDir::new();
        let cache = open(&dir);

        assert_eq!(cache.lookup(&identity(), &signatures(1)), Ok(None));
        assert!(cache.is_empty().unwrap());
    }

    #[test]
    fn a_recorded_file_is_a_hit_with_its_hash() {
        let dir = TestDir::new();
        let cache = open(&dir);

        cache
            .record_clean(&identity(), &sha(ABC), &signatures(1))
            .unwrap();

        assert_eq!(
            cache.lookup(&identity(), &signatures(1)),
            Ok(Some(sha(ABC)))
        );
    }

    #[test]
    fn any_changed_field_is_a_miss() {
        let dir = TestDir::new();
        let cache = open(&dir);
        cache
            .record_clean(&identity(), &sha(ABC), &signatures(1))
            .unwrap();

        let changed = [
            FileIdentity {
                size: 1025,
                ..identity()
            },
            FileIdentity {
                last_write_time: 134_000_000_000_000_001,
                ..identity()
            },
            FileIdentity {
                usn: 987_654_322,
                ..identity()
            },
            FileIdentity {
                file_id: 77,
                ..identity()
            },
            FileIdentity {
                volume: "another-volume".to_owned(),
                ..identity()
            },
        ];

        for file in changed {
            assert_eq!(cache.lookup(&file, &signatures(1)), Ok(None), "{file:?}");
        }
    }

    #[test]
    fn another_signature_set_is_a_miss() {
        let dir = TestDir::new();
        let cache = open(&dir);
        cache
            .record_clean(&identity(), &sha(ABC), &signatures(1))
            .unwrap();

        assert_eq!(cache.lookup(&identity(), &signatures(2)), Ok(None));
    }

    #[test]
    fn recording_again_replaces_the_entry_for_the_file() {
        let dir = TestDir::new();
        let cache = open(&dir);
        cache
            .record_clean(&identity(), &sha(ABC), &signatures(1))
            .unwrap();
        let modified = FileIdentity {
            usn: 987_654_999,
            ..identity()
        };

        cache
            .record_clean(&modified, &sha(EMPTY), &signatures(1))
            .unwrap();

        assert_eq!(cache.len().unwrap(), 1);
        assert_eq!(cache.lookup(&identity(), &signatures(1)), Ok(None));
        assert_eq!(
            cache.lookup(&modified, &signatures(1)),
            Ok(Some(sha(EMPTY)))
        );
    }

    #[test]
    fn entries_survive_reopening() {
        let dir = TestDir::new();
        open(&dir)
            .record_clean(&identity(), &sha(ABC), &signatures(1))
            .unwrap();

        let reopened = SqliteCleanCache::open(&dir.path().join("cache.db")).unwrap();

        assert!(!reopened.recreated);
        assert_eq!(
            reopened.cache.lookup(&identity(), &signatures(1)),
            Ok(Some(sha(ABC)))
        );
    }

    #[test]
    fn purge_removes_only_entries_of_other_signature_sets() {
        let dir = TestDir::new();
        let cache = open(&dir);
        let other_file = FileIdentity {
            file_id: 2,
            ..identity()
        };
        cache
            .record_clean(&identity(), &sha(ABC), &signatures(1))
            .unwrap();
        cache
            .record_clean(&other_file, &sha(ABC), &signatures(2))
            .unwrap();

        let deleted = cache.purge_stale(&signatures(2)).unwrap();

        assert_eq!(deleted, 1);
        assert_eq!(cache.len().unwrap(), 1);
        assert_eq!(
            cache.lookup(&other_file, &signatures(2)),
            Ok(Some(sha(ABC)))
        );
    }

    #[test]
    fn a_corrupt_file_is_replaced_by_an_empty_cache() {
        let dir = TestDir::new();
        let path = dir.path().join("cache.db");
        fs::write(&path, b"this is not a database".repeat(200)).unwrap();

        let opened = SqliteCleanCache::open(&path).unwrap();

        assert!(opened.recreated);
        assert!(opened.cache.is_empty().unwrap());
        opened
            .cache
            .record_clean(&identity(), &sha(ABC), &signatures(1))
            .unwrap();
        assert_eq!(
            opened.cache.lookup(&identity(), &signatures(1)),
            Ok(Some(sha(ABC)))
        );
    }

    #[test]
    fn a_cache_from_a_newer_version_is_replaced() {
        let dir = TestDir::new();
        let path = dir.path().join("cache.db");
        {
            let cache = open(&dir);
            cache
                .record_clean(&identity(), &sha(ABC), &signatures(1))
                .unwrap();
            cache
                .lock()
                .pragma_update(None, "user_version", 999)
                .unwrap();
        }

        let opened = SqliteCleanCache::open(&path).unwrap();

        assert!(opened.recreated);
        assert!(opened.cache.is_empty().unwrap());
    }
}
