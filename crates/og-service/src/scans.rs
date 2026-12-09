//! On-demand scan jobs (HU-19, CU-02).
//!
//! One job runs at a time, on its own thread with low CPU and disk
//! priority. It goes on with the window closed; the window finds it again
//! through the service's status. Pausing and cancelling are checked before
//! each file.

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use og_application::{
    QuarantineError, QuarantineFile, QuarantineRequest, ScanFile, ScanFileError, detection_event,
};
use og_domain::{
    Detection, EventData, EventKind, EventLog, HashBlocklist, ScanEngine, ScanError, ScanJob,
    ScanJobId, ScanJobStore, ScanKind, ScanStatus, Severity, Sha256, Timestamp,
};
use og_infra_fs::{FsFileReader, WalkEvent, walk_files_while};
use og_infra_update::LoadedSignatures;
use og_proto::ScanProgress;

use crate::core::{Services, now};

/// How often the counters of a running job are saved.
const SAVE_EVERY: Duration = Duration::from_secs(2);
/// Most paths a custom scan may list.
pub const MAX_CUSTOM_PATHS: usize = 32;

/// Why a scan did not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartError {
    AlreadyRunning,
    /// No signatures are loaded, so nothing could be detected.
    NoSignatures,
    InvalidPaths(String),
    Store(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Pause,
    Resume,
    Cancel,
}

#[derive(Default)]
struct Requests {
    paused: bool,
    cancelled: bool,
}

#[derive(Debug, Clone)]
struct Counters {
    status: ScanStatus,
    scanned: u64,
    skipped: u64,
    threats: u64,
    quarantined: u64,
    current: Option<String>,
}

/// A job that has not finished.
pub struct RunningScan {
    id: ScanJobId,
    kind: ScanKind,
    target: Option<String>,
    started_at: Timestamp,
    started: Instant,
    counters: Mutex<Counters>,
    requests: Mutex<Requests>,
    wake: Condvar,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl RunningScan {
    fn counters(&self) -> Counters {
        self.counters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn record(&self) -> ScanJob {
        let counters = self.counters();
        ScanJob {
            id: self.id,
            kind: self.kind,
            target: self.target.clone(),
            status: counters.status,
            files_scanned: counters.scanned,
            files_skipped: counters.skipped,
            threats_found: counters.threats,
            started_at: self.started_at,
            finished_at: counters.status.is_finished().then(now),
        }
    }

    fn progress(&self) -> ScanProgress {
        let counters = self.counters();
        ScanProgress {
            job_id: self.id.0,
            kind: self.kind.as_str().to_owned(),
            status: counters.status.as_str().to_owned(),
            files_scanned: counters.scanned,
            files_skipped: counters.skipped,
            threats_found: counters.threats,
            quarantined: Some(counters.quarantined),
            current_path: counters.current,
            started_at: self.started_at.to_string(),
            // A job just finished is still here until it leaves its slot.
            finished_at: counters.status.is_finished().then(|| now().to_string()),
            elapsed_seconds: self.started.elapsed().as_secs(),
        }
    }

    /// Waits while paused; returns false if the job was cancelled.
    fn keep_going(&self) -> bool {
        let requests = self.requests.lock().unwrap_or_else(PoisonError::into_inner);
        if requests.paused && !requests.cancelled {
            // Marked here, by the worker, so "paused" means it really stopped.
            self.update(|counters| counters.status = ScanStatus::Paused);
        }
        let requests = self
            .wake
            .wait_while(requests, |requests| requests.paused && !requests.cancelled)
            .unwrap_or_else(PoisonError::into_inner);
        self.update(|counters| counters.status = ScanStatus::Running);
        !requests.cancelled
    }

    fn update(&self, change: impl FnOnce(&mut Counters)) {
        change(&mut self.counters.lock().unwrap_or_else(PoisonError::into_inner));
    }
}

/// The folders a quick scan covers: where malware usually starts from or
/// lands, for the user who asked. Folders that do not exist are left out.
pub fn quick_scan_roots(client_sid: &str) -> Vec<PathBuf> {
    quick_roots(og_infra_windows::user_profile(client_sid).into_iter())
}

/// What to scan when changes on `volume` (a drive such as `C:`) may have
/// been missed (HU-29): the quick-scan folders of every user that are on
/// it, or the whole volume if none is.
pub fn volume_scan_roots(volume: &str) -> Vec<PathBuf> {
    // shortcut: assumes profiles live in `%SystemDrive%\Users`; read the
    // ProfileList registry key if relocated profiles must be covered.
    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
    let users = PathBuf::from(format!(r"{system_drive}\Users"));
    let profiles = std::fs::read_dir(users)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir());
    let volume_root = PathBuf::from(format!(r"{volume}\"));
    let roots: Vec<PathBuf> = quick_roots(profiles)
        .into_iter()
        .filter(|root| root.starts_with(&volume_root))
        .collect();
    if roots.is_empty() {
        vec![volume_root]
    } else {
        roots
    }
}

fn quick_roots(profiles: impl Iterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for profile in profiles {
        for relative in [
            "Desktop",
            "Downloads",
            "Documents",
            r"AppData\Roaming",
            r"AppData\Local\Temp",
        ] {
            roots.push(profile.join(relative));
        }
    }
    if let Some(program_data) = std::env::var_os("ProgramData") {
        roots.push(
            PathBuf::from(program_data).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        );
    }
    if let Some(windows) = std::env::var_os("SystemRoot") {
        roots.push(PathBuf::from(windows).join("Temp"));
    }
    roots.retain(|root| root.exists());
    roots
}

/// Checks the paths of a custom scan: absolute, and not too many.
pub fn custom_scan_roots(paths: &[String]) -> Result<Vec<PathBuf>, StartError> {
    if paths.is_empty() {
        return Err(StartError::InvalidPaths("no paths given".to_owned()));
    }
    if paths.len() > MAX_CUSTOM_PATHS {
        return Err(StartError::InvalidPaths(format!(
            "at most {MAX_CUSTOM_PATHS} paths"
        )));
    }
    paths
        .iter()
        .map(|path| {
            let path = PathBuf::from(path);
            if path.is_absolute() {
                Ok(path)
            } else {
                Err(StartError::InvalidPaths(format!(
                    "not an absolute path: {}",
                    path.display()
                )))
            }
        })
        .collect()
}

/// Starts a job over `roots`.
pub fn start(
    services: &Arc<Services>,
    kind: ScanKind,
    roots: Vec<PathBuf>,
) -> Result<ScanJobId, StartError> {
    let mut slot = services.scan.lock().unwrap_or_else(PoisonError::into_inner);
    if slot.is_some() {
        return Err(StartError::AlreadyRunning);
    }
    let signatures = services
        .signatures
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .ok_or(StartError::NoSignatures)?;
    // Exclusions may have been changed directly in the database, such as by
    // `og-cli`; the job uses the stored ones.
    let _ = services.exclusions.list();

    let target = (kind == ScanKind::Custom).then(|| {
        roots
            .iter()
            .map(|root| root.display().to_string())
            .collect::<Vec<_>>()
            .join("\n")
    });
    let started_at = now();
    let id = services
        .state
        .create(kind, target.as_deref(), started_at)
        .map_err(|error| StartError::Store(error.to_string()))?;

    let job = Arc::new(RunningScan {
        id,
        kind,
        target,
        started_at,
        started: Instant::now(),
        counters: Mutex::new(Counters {
            status: ScanStatus::Running,
            scanned: 0,
            skipped: 0,
            threats: 0,
            quarantined: 0,
            current: None,
        }),
        requests: Mutex::new(Requests::default()),
        wake: Condvar::new(),
        thread: Mutex::new(None),
    });

    let thread = {
        let services = services.clone();
        let job = job.clone();
        std::thread::Builder::new()
            .name(format!("og-scan-{}", id.0))
            .spawn(move || run(&services, &job, &roots, &signatures))
            .map_err(|error| StartError::Store(error.to_string()))?
    };
    *job.thread.lock().unwrap_or_else(PoisonError::into_inner) = Some(thread);
    *slot = Some(job);
    services
        .log
        .write(&format!("{} scan {} started", kind.as_str(), id.0));
    Ok(id)
}

/// Pauses, resumes or cancels the job in progress. Returns false if there is
/// none.
pub fn control(services: &Services, action: Control) -> bool {
    let Some(job) = services
        .scan
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
    else {
        return false;
    };
    {
        let mut requests = job.requests.lock().unwrap_or_else(PoisonError::into_inner);
        match action {
            Control::Pause => requests.paused = true,
            Control::Resume => requests.paused = false,
            Control::Cancel => requests.cancelled = true,
        }
        job.wake.notify_all();
    }
    // The status changes when the worker actually stops or resumes.
    true
}

/// The job in progress, or the last one recorded.
pub fn progress(services: &Services) -> Option<ScanProgress> {
    if let Some(job) = services
        .scan
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
    {
        return Some(job.progress());
    }
    let job = services.state.latest().ok().flatten()?;
    let elapsed = job
        .finished_at
        .map(|end| end.unix_seconds() - job.started_at.unix_seconds())
        .unwrap_or_default();
    Some(ScanProgress {
        job_id: job.id.0,
        kind: job.kind.as_str().to_owned(),
        status: job.status.as_str().to_owned(),
        files_scanned: job.files_scanned,
        files_skipped: job.files_skipped,
        threats_found: job.threats_found,
        quarantined: None,
        current_path: None,
        started_at: job.started_at.to_string(),
        finished_at: job.finished_at.map(|at| at.to_string()),
        elapsed_seconds: u64::try_from(elapsed).unwrap_or(0),
    })
}

/// Cancels the job in progress and waits for it, as the service stops.
pub fn stop(services: &Services) {
    let job = services
        .scan
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(job) = job {
        control(services, Control::Cancel);
        let thread = job
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

/// The signatures in use, as the scan engine port.
struct Engine(Arc<LoadedSignatures>);

impl ScanEngine for Engine {
    fn scan(&self, data: &[u8]) -> Result<Vec<Detection>, ScanError> {
        self.0.engine.scan(data)
    }
}

/// The list of known hashes in use, as the port.
struct Blocklist(Arc<LoadedSignatures>);

impl HashBlocklist for Blocklist {
    fn lookup(&self, hash: &Sha256) -> Option<String> {
        self.0.blocklist.lookup(hash)
    }
}

fn run(
    services: &Arc<Services>,
    job: &RunningScan,
    roots: &[PathBuf],
    signatures: &Arc<LoadedSignatures>,
) {
    og_infra_windows::enter_background_mode();

    let scan_file = ScanFile::new(
        Arc::new(FsFileReader::default()),
        Arc::new(Blocklist(signatures.clone())),
        Arc::new(Engine(signatures.clone())),
    )
    .with_cache(services.cache.clone(), signatures.signature_set)
    .with_exclusions(services.active_exclusions.clone());
    let quarantine = QuarantineFile::new(services.vault.clone(), services.state.clone());

    let mut last_save = Instant::now();
    let mut cancelled = false;
    for root in roots {
        walk_files_while(root, &mut |event| {
            if !job.keep_going() {
                cancelled = true;
                return ControlFlow::Break(());
            }
            match event {
                WalkEvent::File(path) => scan_one(services, job, &scan_file, &quarantine, path),
                WalkEvent::SkippedLink(_) | WalkEvent::Error { .. } => {
                    job.update(|counters| counters.skipped += 1);
                }
            }
            if last_save.elapsed() >= SAVE_EVERY {
                let _ = services.state.save(&job.record());
                last_save = Instant::now();
            }
            ControlFlow::Continue(())
        });
        if cancelled {
            break;
        }
    }

    finish(
        services,
        job,
        if cancelled {
            ScanStatus::Cancelled
        } else {
            ScanStatus::Done
        },
    );
}

fn scan_one(
    services: &Services,
    job: &RunningScan,
    scan_file: &ScanFile,
    quarantine: &QuarantineFile,
    path: &Path,
) {
    job.update(|counters| counters.current = Some(path.display().to_string()));
    let report = match scan_file.execute(path) {
        Ok(report) => report,
        // Excluded files are the user's choice, not a problem.
        Err(ScanFileError::Excluded(_)) => return,
        Err(_) => {
            job.update(|counters| counters.skipped += 1);
            return;
        }
    };
    job.update(|counters| counters.scanned += 1);
    let Some(detection) = report.verdict.primary() else {
        return;
    };
    job.update(|counters| counters.threats += 1);

    let request = QuarantineRequest {
        path,
        sha256: &report.sha256,
        detection,
        // Nobody is there to confirm, so nothing in the Windows folder is
        // taken away (AM-12).
        allow_system_path: false,
        at: now(),
    };
    match quarantine.execute(request) {
        Ok(_) => job.update(|counters| counters.quarantined += 1),
        Err(error) => {
            // The quarantine records its own failures; a refused system
            // file has not been recorded yet.
            if matches!(error, QuarantineError::SystemPath) {
                let event = EventData {
                    details: Some(
                        "in the Windows folder: not quarantined without confirmation".to_owned(),
                    ),
                    ..detection_event(path, &report.sha256, detection, "none", now())
                };
                let _ = services.state.record(&event);
            }
        }
    }
}

fn finish(services: &Services, job: &RunningScan, status: ScanStatus) {
    // Recorded first and shown as finished last: whoever sees the job as
    // finished also finds its record and its event.
    let record = ScanJob {
        status,
        finished_at: Some(now()),
        ..job.record()
    };
    let _ = services.state.save(&record);

    let counters = job.counters();
    let event = EventData {
        action: Some(format!("scan_{}", status.as_str())),
        details: Some(format!(
            "{} scan: {} scanned, {} skipped, {} threats, {} quarantined",
            job.kind.as_str(),
            counters.scanned,
            counters.skipped,
            counters.threats,
            counters.quarantined
        )),
        ..EventData::new(
            record.finished_at.unwrap_or_else(now),
            EventKind::Scan,
            if counters.threats > 0 {
                Severity::Warning
            } else {
                Severity::Info
            },
        )
    };
    let _ = services.state.record(&event);
    services.log.write(&format!(
        "{} scan {} {}",
        job.kind.as_str(),
        job.id.0,
        status.as_str()
    ));
    job.update(|counters| {
        counters.status = status;
        counters.current = None;
    });

    // The job is over: another one may start.
    let mut slot = services.scan.lock().unwrap_or_else(PoisonError::into_inner);
    if slot.as_ref().is_some_and(|current| current.id == job.id) {
        *slot = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_paths_must_be_absolute_and_few() {
        assert!(custom_scan_roots(&[r"C:\datos".to_owned()]).is_ok());
        assert!(matches!(
            custom_scan_roots(&[]),
            Err(StartError::InvalidPaths(_))
        ));
        assert!(matches!(
            custom_scan_roots(&["datos".to_owned()]),
            Err(StartError::InvalidPaths(_))
        ));
        let many: Vec<String> = (0..=MAX_CUSTOM_PATHS)
            .map(|i| format!(r"C:\d{i}"))
            .collect();
        assert!(matches!(
            custom_scan_roots(&many),
            Err(StartError::InvalidPaths(_))
        ));
    }

    #[test]
    fn a_quick_scan_of_an_unknown_user_keeps_the_system_folders() {
        let roots = quick_scan_roots("S-1-5-21-1-2-3-999999");

        assert!(roots.iter().all(|root| root.exists()));
        assert!(
            roots
                .iter()
                .all(|root| !root.to_string_lossy().contains("Users")),
            "{roots:?}"
        );
    }
}
