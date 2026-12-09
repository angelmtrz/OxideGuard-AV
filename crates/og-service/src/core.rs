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
    /// The exclusions in force, shared with the scans.
    pub active_exclusions: SharedExclusions,
    /// The clean-file cache, shared with the scans.
    pub cache: Arc<SqliteCleanCache>,
    /// The scan in progress, if any (HU-19).
    pub scan: Mutex<Option<Arc<crate::scans::RunningScan>>>,
    /// `None` when no signatures are installed or they could not be loaded.
    /// Replaced whole when a new version is installed.
    pub signatures: RwLock<Option<Arc<LoadedSignatures>>>,
    /// Held while a signature update runs, so two never overlap.
    pub update_lock: Mutex<()>,
    /// What real-time watching has seen since the start (HU-29, HU-30).
    pub monitor: crate::monitor::Counters,
}

/// The running service, independent of how it was started (by Windows or in
/// a console).
pub struct Core {
    services: Arc<Services>,
    pipe: PipeServer,
    updater: crate::updates::Updater,
    watcher: crate::monitor::Watcher,
}

impl Core {
    /// Prepares the data folder, opens the databases and starts listening on
    /// `pipe_name`. The error is a message for the log or the console.
    pub fn start(
        data_dir: &Path,
        pipe_name: &str,
        trust_clients: bool,
        trace_monitor: bool,
    ) -> Result<Self, String> {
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
        let active_exclusions = SharedExclusions::default();
        let exclusions = ManageExclusions::new(state.clone(), active_exclusions.clone())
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

        // A scan left unfinished by a service that stopped abruptly is
        // recorded as failed: it cannot be resumed.
        match og_domain::ScanJobStore::fail_unfinished(state.as_ref(), now()) {
            Ok(0) => {}
            Ok(count) => log.write(&format!("{count} interrupted scans marked as failed")),
            Err(error) => log.write(&format!("could not check for interrupted scans: {error}")),
        }

        let services = Arc::new(Services {
            data_dir: data_dir.to_owned(),
            log,
            state,
            vault,
            exclusions,
            active_exclusions,
            cache: Arc::new(cache.cache),
            scan: Mutex::new(None),
            signatures: RwLock::new(signatures),
            update_lock: Mutex::new(()),
            monitor: crate::monitor::Counters::default(),
        });

        // If the name is taken, another process got there first, perhaps to
        // pose as the service: starting without the pipe would hide that.
        let handler = Arc::new(crate::ipc::Handler::new(services.clone(), trust_clients));
        let pipe = PipeServer::start(pipe_name, handler).map_err(|error| {
            let message = format!(
                "no se pudo crear el canal {pipe_name}: {error}. Si ya existe, otro proceso lo \
                 ocupa"
            );
            services.log.write(&message);
            message
        })?;

        let updater = crate::updates::Updater::start(services.clone());
        // After the signatures, so a gap found at once can be scanned.
        let watcher = crate::monitor::Watcher::start(services.clone(), pipe_name, trace_monitor);

        services
            .log
            .write(&format!("ready in {} ms", started.elapsed().as_millis()));
        Ok(Self {
            services,
            pipe,
            updater,
            watcher,
        })
    }

    /// Stops serving clients, records the stop and closes the databases.
    pub fn stop(self) {
        // First, so the last positions read are saved while the database is open.
        self.watcher.stop();
        self.updater.stop();
        self.pipe.stop();
        // A scan in progress is stopped and recorded as such.
        crate::scans::stop(&self.services);
        self.services.log.write("stopped");
    }
}
