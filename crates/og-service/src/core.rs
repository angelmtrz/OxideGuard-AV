use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use og_application::{ManageExclusions, SharedExclusions};
use og_infra_fs::FsQuarantineVault;
use og_infra_sqlite::{SqliteCleanCache, StateDb};
use og_infra_update::LoadedSignatures;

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
    // Held open for as long as the service runs. The requests that use them
    // arrive with the pipe (HU-20) and real-time protection.
    _state: Arc<StateDb>,
    _cache: SqliteCleanCache,
    _vault: FsQuarantineVault,
    _exclusions: ManageExclusions,
    // `None` when no signatures are installed or they could not be loaded.
    _signatures: Option<LoadedSignatures>,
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
        let fail = |message: String| {
            log.write(&message);
            message
        };

        let state = StateDb::open(&data_dir.join("state.db"))
            .map(Arc::new)
            .map_err(|error| fail(format!("no se pudo abrir state.db: {error}")))?;

        let cache = SqliteCleanCache::open(&data_dir.join("cache.db"))
            .map_err(|error| fail(format!("no se pudo abrir cache.db: {error}")))?;
        if cache.recreated {
            log.write("cache.db was unusable and has been recreated empty");
        }

        // Loading them puts them in force for the scans to come, and reveals
        // rows that OxideGuard did not write (threat AM-15).
        let exclusions = ManageExclusions::new(state.clone(), SharedExclusions::default())
            .map_err(|error| fail(format!("no se pudieron leer las exclusiones: {error}")))?;
        match exclusions.list() {
            Ok(listing) if listing.rejected > 0 => log.write(&format!(
                "WARNING: {} stored exclusions are not valid and are ignored; \
                 state.db may have been modified by another program",
                listing.rejected
            )),
            Ok(listing) => log.write(&format!("{} exclusions in force", listing.exclusions.len())),
            Err(error) => log.write(&format!("could not list the exclusions: {error}")),
        }

        // A key that cannot be read stops the start: replacing it would make
        // every quarantined file unrecoverable.
        let vault = FsQuarantineVault::open(&data_dir.join("quarantine"))
            .map_err(|error| fail(format!("no se pudo abrir la cuarentena: {error}")))?;

        let signatures = crate::signatures::load(data_dir, &state, &log);

        log.write(&format!("ready in {} ms", started.elapsed().as_millis()));
        Ok(Self {
            log,
            _state: state,
            _cache: cache.cache,
            _vault: vault,
            _exclusions: exclusions,
            _signatures: signatures,
        })
    }

    /// Records the stop and closes the databases.
    pub fn stop(self) {
        self.log.write("stopped");
    }
}
