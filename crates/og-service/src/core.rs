use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use og_infra_sqlite::{SqliteCleanCache, StateDb};

use crate::log::Log;

/// Folder for the service's data when none is given: `%ProgramData%\OxideGuard`.
pub fn default_data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("OxideGuard")
}

/// The running service, independent of how it was started (by Windows or in
/// a console).
pub struct Core {
    log: Log,
    // Held open for as long as the service runs. The use cases that read and
    // write them arrive with later stories.
    _state: StateDb,
    _cache: SqliteCleanCache,
}

impl Core {
    /// Prepares the data folder and opens the databases. The error is a
    /// message for the log or the console.
    pub fn start(data_dir: &Path) -> Result<Self, String> {
        let started = Instant::now();

        fs::create_dir_all(data_dir).map_err(|error| {
            format!(
                "no se pudo crear la carpeta de datos {}: {error}",
                data_dir.display()
            )
        })?;
        let log = Log::open(&data_dir.join("service.log"));
        log.write(&format!(
            "starting og-service {}",
            env!("CARGO_PKG_VERSION")
        ));

        let state = StateDb::open(&data_dir.join("state.db")).map_err(|error| {
            let message = format!("no se pudo abrir state.db: {error}");
            log.write(&message);
            message
        })?;

        let cache = SqliteCleanCache::open(&data_dir.join("cache.db")).map_err(|error| {
            let message = format!("no se pudo abrir cache.db: {error}");
            log.write(&message);
            message
        })?;
        if cache.recreated {
            log.write("cache.db was unusable and has been recreated empty");
        }

        log.write(&format!("ready in {} ms", started.elapsed().as_millis()));
        Ok(Self {
            log,
            _state: state,
            _cache: cache.cache,
        })
    }

    /// Records the stop and closes the databases.
    pub fn stop(self) {
        self.log.write("stopped");
    }
}
