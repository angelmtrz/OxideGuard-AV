//! Loading the signatures in use when the service starts (HU-56).
//!
//! The service only loads compiled rules: compiling them takes about twice
//! the memory, and that peak would stay in a process that runs for weeks.
//! When the compiled rules must be rebuilt, the service starts a copy of
//! itself that compiles them and exits.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use og_domain::{SignatureVersion, SignatureVersionStore};
use og_infra_sqlite::StateDb;
use og_infra_update::{LoadError, LoadedSignatures, SignatureFolder};
use og_signatures::trusted_keys;

use crate::log::Log;

/// Command line argument that runs the helper.
pub const COMPILE_COMMAND: &str = "compile-signatures";

/// Longest wait for the helper. Compiling the reference set takes seconds;
/// a helper still running after this is stuck.
const COMPILE_TIMEOUT: Duration = Duration::from_secs(300);

pub fn folder(data_dir: &Path) -> Result<SignatureFolder, String> {
    let path = data_dir.join("signatures");
    SignatureFolder::open(&path, trusted_keys())
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// Loads the version in use. `None` means the service runs without
/// signatures, which the log explains; that is not a reason not to start.
pub fn load(data_dir: &Path, state: &StateDb, log: &Log) -> Option<LoadedSignatures> {
    if cfg!(debug_assertions) {
        log.write(
            "WARNING: debug build: signature packages signed with the public test key are accepted",
        );
    }
    let version = match state.active() {
        Ok(Some(version)) => version,
        Ok(None) => {
            log.write("no signatures installed: nothing will be detected");
            return None;
        }
        Err(error) => {
            log.write(&format!(
                "could not read the signature version in use: {error}"
            ));
            return None;
        }
    };
    let folder = match folder(data_dir) {
        Ok(folder) => folder,
        Err(error) => {
            log.write(&error);
            return None;
        }
    };

    let started = Instant::now();
    match folder.load(&version) {
        Ok(loaded) => {
            loaded_message(log, &version, started);
            return Some(loaded);
        }
        Err(LoadError::NeedsCompile(reason)) => {
            log.write(&format!(
                "compiled rules unusable, rebuilding them: {reason}"
            ));
        }
        Err(error) => {
            log.write(&error.to_string());
            return None;
        }
    }

    if let Err(error) = run_helper(data_dir) {
        log.write(&format!("the rules could not be rebuilt: {error}"));
        return None;
    }
    let started = Instant::now();
    match folder.load(&version) {
        Ok(loaded) => {
            loaded_message(log, &version, started);
            Some(loaded)
        }
        Err(error) => {
            log.write(&format!("the rebuilt rules could not be loaded: {error}"));
            None
        }
    }
}

fn loaded_message(log: &Log, version: &SignatureVersion, started: Instant) {
    log.write(&format!(
        "signatures version {} loaded in {} ms ({} rules)",
        version.version,
        started.elapsed().as_millis(),
        version.rules_count
    ));
}

/// Runs this same program as the compiling helper and waits for it.
fn run_helper(data_dir: &Path) -> Result<(), String> {
    let program = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut child = Command::new(program)
        .arg(COMPILE_COMMAND)
        .arg("--data-dir")
        .arg(data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("could not start the helper: {error}"))?;

    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                let mut message = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut stderr, &mut message);
                }
                return Err(format!("the helper failed ({status}): {}", message.trim()));
            }
            Ok(None) if started.elapsed() > COMPILE_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("the helper did not finish in time".to_owned());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(error) => return Err(error.to_string()),
        }
    }
}

/// The helper itself: compiles the rules of the version in use and exits.
pub fn compile(data_dir: &Path) -> Result<(), String> {
    let state = StateDb::open(&data_dir.join("state.db")).map_err(|error| error.to_string())?;
    let version = state
        .active()
        .map_err(|error| error.to_string())?
        .ok_or("no signatures installed")?;
    folder(data_dir)?
        .compile(&version)
        .map(|_| ())
        .map_err(|error| error.to_string())
}
