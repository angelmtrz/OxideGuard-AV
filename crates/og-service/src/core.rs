use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime};

use og_application::{ManageExclusions, SharedExclusions};
use og_domain::Timestamp;
use og_infra_fs::FsQuarantineVault;
use og_infra_ipc::PipeServer;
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

pub fn now() -> Timestamp {
    Timestamp::from_system_time(SystemTime::now())
}

/// What the service holds while it runs, shared between its threads.
pub struct Services {
    pub data_dir: PathBuf,
    pub log: Log,
    pub state: Arc<StateDb>,
    pub vault: Arc<FsQuarantineVault>,
    pub exclusions: ManageExclusions,
    /// `None` when no signatures are installed or they could not be loaded.
    /// Replaced whole when a new version is installed.
    pub signatures: RwLock<Option<Arc<LoadedSignatures>>>,
    /// Held while a signature update runs, so two never overlap.
    pub update_lock: Mutex<()>,
}

/// The running service, independent of how it was started (by Windows or in
/// a console).
pub struct Core {
    services: Arc<Services>,
    // Held open for as long as the service runs; real-time protection will
    // use it.
    _cache: SqliteCleanCache,
    pipe: PipeServer,
    updater: crate::updates::Updater,
}

impl Core {
    /// Prepares the data folder, opens the databases and starts listening on
    /// `pipe_name`. The error is a message for the log or the console.
    pub fn start(data_dir: &Path, pipe_name: &str) -> Result<Self, String> {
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
            .map(Arc::new)
            .map_err(|error| fail(format!("no se pudo abrir la cuarentena: {error}")))?;

        let signatures = crate::signatures::load(data_dir, &state, &log).map(Arc::new);

        let services = Arc::new(Services {
            data_dir: data_dir.to_owned(),
            log,
            state,
            vault,
            exclusions,
            signatures: RwLock::new(signatures),
            update_lock: Mutex::new(()),
        });

        // If the name is taken, another process got there first, perhaps to
        // pose as the service: starting without the pipe would hide that.
        let handler = Arc::new(crate::ipc::Handler::new(services.clone()));
        let pipe = PipeServer::start(pipe_name, handler).map_err(|error| {
            let message = format!(
                "no se pudo crear el canal {pipe_name}: {error}. Si ya existe, otro proceso lo \
                 ocupa"
            );
            services.log.write(&message);
            message
        })?;

        let updater = crate::updates::Updater::start(services.clone());

        services
            .log
            .write(&format!("ready in {} ms", started.elapsed().as_millis()));
        Ok(Self {
            services,
            _cache: cache.cache,
            pipe,
            updater,
        })
    }

    /// Stops serving clients, records the stop and closes the databases.
    pub fn stop(self) {
        self.updater.stop();
        self.pipe.stop();
        self.services.log.write("stopped");
    }
}
