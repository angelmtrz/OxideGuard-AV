use std::error::Error;
use std::fmt;
use std::path::Path;
use std::time::Duration;

use rusqlite::Connection;

/// A database could not be opened or used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbError {
    /// The file failed SQLite's integrity check.
    Corrupt(String),
    /// The file was written by a newer version of OxideGuard.
    NewerSchema { found: u32, supported: u32 },
    /// Any other failure, with SQLite's description.
    Sqlite(String),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbError::Corrupt(detail) => write!(f, "database is corrupt: {detail}"),
            DbError::NewerSchema { found, supported } => write!(
                f,
                "database schema version {found} is newer than the supported version {supported}"
            ),
            DbError::Sqlite(message) => write!(f, "database error: {message}"),
        }
    }
}

impl Error for DbError {}

impl From<rusqlite::Error> for DbError {
    fn from(error: rusqlite::Error) -> Self {
        DbError::Sqlite(error.to_string())
    }
}

/// How hard SQLite tries to get data onto the disk before returning.
#[derive(Clone, Copy)]
pub(crate) enum Durability {
    /// Survives a power loss. For data that cannot be rebuilt.
    Full,
    /// May lose recent writes, or the whole file, on a power loss. Only for
    /// data that can be rebuilt.
    Off,
}

/// Opens a database, checks its integrity and brings its schema up to date.
///
/// `migrations[n]` upgrades the schema from version `n` to `n + 1`. A
/// published migration must never be edited: new changes are appended.
pub(crate) fn open(
    path: &Path,
    durability: Durability,
    migrations: &[&str],
) -> Result<Connection, DbError> {
    let connection = Connection::open(path)?;
    connection.busy_timeout(Duration::from_secs(5))?;

    // `quick_check` skips the slow cross-checks of indexes against tables,
    // which is enough to detect a damaged file at start-up.
    let check: String = connection
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(|error| DbError::Corrupt(error.to_string()))?;
    if check != "ok" {
        return Err(DbError::Corrupt(check));
    }

    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(
        None,
        "synchronous",
        match durability {
            Durability::Full => "FULL",
            Durability::Off => "OFF",
        },
    )?;
    connection.pragma_update(None, "foreign_keys", true)?;

    migrate(&connection, migrations)?;
    Ok(connection)
}

fn migrate(connection: &Connection, migrations: &[&str]) -> Result<(), DbError> {
    let current: u32 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let supported = migrations.len() as u32;
    if current > supported {
        return Err(DbError::NewerSchema {
            found: current,
            supported,
        });
    }

    for (index, migration) in migrations.iter().enumerate().skip(current as usize) {
        // Each step and its version number are committed together, so an
        // interrupted upgrade resumes at the step that did not finish.
        let transaction = connection.unchecked_transaction()?;
        transaction.execute_batch(migration)?;
        transaction.pragma_update(None, "user_version", index as u32 + 1)?;
        transaction.commit()?;
    }
    Ok(())
}

pub(crate) fn schema_version(connection: &Connection) -> Result<u32, DbError> {
    Ok(connection.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}
