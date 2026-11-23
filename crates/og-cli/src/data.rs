//! Access to the data folder shared with the service: `state.db` and the
//! quarantine vault.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use og_domain::{SignatureVersion, SignatureVersionStore, Timestamp};
use og_infra_fs::FsQuarantineVault;
use og_infra_sqlite::StateDb;
use og_infra_update::{LoadError, LoadedSignatures, SignatureFolder};
use og_signatures::trusted_keys;

/// Opens `state.db` in the folder, creating both if they do not exist.
pub fn open_state(data_dir: &Path) -> Result<Arc<StateDb>, String> {
    fs::create_dir_all(data_dir).map_err(|error| format!("{}: {error}", data_dir.display()))?;
    let path = data_dir.join("state.db");
    StateDb::open(&path)
        .map(Arc::new)
        .map_err(|error| format!("{}: {error}", path.display()))
}

pub fn open_vault(data_dir: &Path) -> Result<Arc<FsQuarantineVault>, String> {
    let path = data_dir.join("quarantine");
    FsQuarantineVault::open(&path)
        .map(Arc::new)
        .map_err(|error| format!("{}: {error}", path.display()))
}

pub fn signature_folder(data_dir: &Path) -> Result<SignatureFolder, String> {
    let path = data_dir.join("signatures");
    SignatureFolder::open(&path, trusted_keys())
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// Loads the signatures in use. The command line is a short-lived process,
/// so if the compiled rules must be rebuilt it does so itself.
pub fn load_installed(
    data_dir: &Path,
    state: &StateDb,
) -> Result<(SignatureVersion, LoadedSignatures), String> {
    let version = state
        .active()
        .map_err(|error| error.to_string())?
        .ok_or("no hay firmas instaladas en la carpeta de datos; usa og-cli update")?;
    let folder = signature_folder(data_dir)?;

    let loaded = match folder.load(&version) {
        Ok(loaded) => loaded,
        Err(LoadError::NeedsCompile(_)) => {
            folder
                .compile(&version)
                .map_err(|error| format!("no se pudieron recompilar las firmas: {error}"))?;
            folder.load(&version).map_err(|error| error.to_string())?
        }
        Err(error) => return Err(error.to_string()),
    };
    Ok((version, loaded))
}

/// Who is running the command, for the audit trail.
///
/// The service will record the SID it gets from the pipe (HU-20). The
/// command line has no such guarantee, so it records the account name and
/// says where it came from.
pub fn actor() -> String {
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "desconocido".to_owned());
    match std::env::var("USERDOMAIN") {
        Ok(domain) => format!("og-cli:{domain}\\{user}"),
        Err(_) => format!("og-cli:{user}"),
    }
}

pub fn now() -> Timestamp {
    Timestamp::from_system_time(SystemTime::now())
}
