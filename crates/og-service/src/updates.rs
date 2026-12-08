//! Automatic signature updates (HU-15).

use std::ffi::OsStr;
use std::fs;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use og_domain::{
    EventData, EventKind, EventLog, SETTING_UPDATE_URL, SettingStore, Severity,
    SignatureVersionStore,
};
use og_infra_update::{SourceUrl, download_package, fetch_index};
use og_proto::{UpdateOutcome, UpdateResult};

use crate::core::{Services, now};

/// Wait before the first check, so it does not slow the start.
const FIRST_CHECK: Duration = Duration::from_secs(60);
/// Wait between checks that went well.
const INTERVAL: Duration = Duration::from_secs(4 * 60 * 60);
/// Waits after consecutive failed checks; the last one repeats.
const RETRIES: [Duration; 3] = [
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(60 * 60),
];

/// How long to wait for the next check, given the last outcome and the
/// failures in a row before it, which this updates.
pub fn next_delay(outcome: UpdateOutcome, failures: &mut usize) -> Duration {
    if outcome == UpdateOutcome::Failed {
        *failures += 1;
        RETRIES[(*failures - 1).min(RETRIES.len() - 1)]
    } else {
        *failures = 0;
        INTERVAL
    }
}

/// Looks for new signatures now and installs them if there are any.
///
/// Only one check runs at a time: a request through the pipe waits for the
/// periodic one, and the other way round.
pub fn check_now(services: &Services) -> UpdateResult {
    let _running = services
        .update_lock
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let active = services.state.active().ok().flatten().map(|v| v.version);
    let result = check(services, active);

    if result.outcome() == UpdateOutcome::Failed {
        let message = result.message.clone().unwrap_or_default();
        services
            .log
            .write(&format!("signature update failed: {message}"));
    }
    result
}

fn check(services: &Services, active: Option<u64>) -> UpdateResult {
    let url = match services.state.setting(SETTING_UPDATE_URL) {
        Ok(Some(url)) => url,
        Ok(None) => return result(UpdateOutcome::NotConfigured, active, None),
        Err(error) => return result(UpdateOutcome::Failed, active, Some(error.to_string())),
    };
    match download_and_install(services, &url, active) {
        Ok(result) => result,
        Err(message) => {
            // Errors of the installation itself are recorded by it; these
            // are the ones before it, such as the network.
            record_failure(services, &message);
            result(UpdateOutcome::Failed, active, Some(message))
        }
    }
}

fn download_and_install(
    services: &Services,
    url: &str,
    active: Option<u64>,
) -> Result<UpdateResult, String> {
    let source = SourceUrl::parse(url).map_err(|error| format!("update address: {error}"))?;
    let index = fetch_index(&source).map_err(|error| error.to_string())?;
    if active.is_some_and(|active| index.version <= active) {
        return Ok(result(UpdateOutcome::UpToDate, active, None));
    }

    let package = download_package(&index).map_err(|error| error.to_string())?;
    let downloads = services.data_dir.join("downloads");
    fs::create_dir_all(&downloads).map_err(|error| error.to_string())?;
    let file = downloads.join(format!("{}.ogsig", index.version));
    fs::write(&file, package).map_err(|error| error.to_string())?;

    // Verifying, compiling and switching run in a separate process.
    let installed = crate::signatures::run_helper(&[
        OsStr::new(crate::signatures::INSTALL_COMMAND),
        OsStr::new("--data-dir"),
        services.data_dir.as_os_str(),
        OsStr::new("--package"),
        file.as_os_str(),
    ]);
    let _ = fs::remove_file(&file);
    if let Err(message) = installed {
        return Ok(result(UpdateOutcome::Failed, active, Some(message)));
    }

    // The service starts using the new version without restarting.
    let loaded = crate::signatures::load(&services.data_dir, &services.state, &services.log);
    *services
        .signatures
        .write()
        .unwrap_or_else(PoisonError::into_inner) = loaded.map(Arc::new);
    Ok(result(UpdateOutcome::Installed, Some(index.version), None))
}

fn result(outcome: UpdateOutcome, version: Option<u64>, message: Option<String>) -> UpdateResult {
    UpdateResult {
        outcome: outcome as i32,
        version,
        message,
    }
}

fn record_failure(services: &Services, message: &str) {
    let event = EventData {
        action: Some("update_failed".to_owned()),
        details: Some(message.to_owned()),
        ..EventData::new(now(), EventKind::Update, Severity::Warning)
    };
    let _ = services.state.record(&event);
}

/// Records, at most once a day, that the signatures in use are out of date
/// (RF-09: the dashboard also shows it).
fn warn_if_stale(services: &Services, last_warned_day: &mut Option<i64>) {
    let Ok(Some(version)) = services.state.active() else {
        return;
    };
    let at = now();
    let today = at.unix_seconds().div_euclid(86_400);
    if !version.is_stale(at) || *last_warned_day == Some(today) {
        return;
    }
    *last_warned_day = Some(today);
    let event = EventData {
        action: Some("signatures_stale".to_owned()),
        details: Some(format!(
            "signatures version {} are {} days old",
            version.version,
            version.age_days(at)
        )),
        ..EventData::new(at, EventKind::Update, Severity::Warning)
    };
    let _ = services.state.record(&event);
}

/// The thread that checks for new signatures periodically.
pub struct Updater {
    stop: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl Updater {
    pub fn start(services: Arc<Services>) -> Self {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let signal = stop.clone();
        let thread = std::thread::Builder::new()
            .name("og-updates".to_owned())
            .spawn(move || run(&services, &signal))
            .ok();
        Self { stop, thread }
    }

    pub fn stop(mut self) {
        let (stopped, wake) = &*self.stop;
        *stopped.lock().unwrap_or_else(PoisonError::into_inner) = true;
        wake.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn run(services: &Services, stop: &(Mutex<bool>, Condvar)) {
    let mut delay = FIRST_CHECK;
    let mut failures = 0;
    let mut last_warned_day = None;
    loop {
        if wait(stop, delay) {
            return;
        }
        let outcome = check_now(services).outcome();
        warn_if_stale(services, &mut last_warned_day);
        delay = next_delay(outcome, &mut failures);
    }
}

/// Waits for `delay` or until asked to stop; true means stop.
fn wait(stop: &(Mutex<bool>, Condvar), delay: Duration) -> bool {
    let (stopped, wake) = stop;
    let guard = stopped.lock().unwrap_or_else(PoisonError::into_inner);
    let (guard, _) = wake
        .wait_timeout_while(guard, delay, |stopped| !*stopped)
        .unwrap_or_else(PoisonError::into_inner);
    *guard
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_back_off_and_success_resets() {
        let mut failures = 0;

        let waits: Vec<Duration> = [
            UpdateOutcome::Failed,
            UpdateOutcome::Failed,
            UpdateOutcome::Failed,
            UpdateOutcome::Failed,
            UpdateOutcome::UpToDate,
            UpdateOutcome::Failed,
        ]
        .into_iter()
        .map(|outcome| next_delay(outcome, &mut failures))
        .collect();

        assert_eq!(
            waits,
            [
                RETRIES[0], RETRIES[1], RETRIES[2], RETRIES[2], INTERVAL, RETRIES[0]
            ]
        );
    }

    #[test]
    fn not_configured_and_installed_wait_the_normal_interval() {
        let mut failures = 2;

        assert_eq!(
            next_delay(UpdateOutcome::NotConfigured, &mut failures),
            INTERVAL
        );
        assert_eq!(failures, 0);
        assert_eq!(
            next_delay(UpdateOutcome::Installed, &mut failures),
            INTERVAL
        );
    }
}
