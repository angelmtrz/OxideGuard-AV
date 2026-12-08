use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use og_application::{
    FileReport, ManageExclusions, QuarantineError, QuarantineFile, QuarantineRequest, ScanFile,
    ScanFileError, SharedExclusions, detection_event, signature_set_id,
};
use og_domain::{
    EventData, EventKind, EventLog, ReadError, ScanError, Severity, SignatureSetId, VaultError,
};
use og_infra_fs::{FsFileReader, MemoryHashBlocklist, WalkEvent, load_rule_sources, walk_files};
use og_infra_sqlite::{SqliteCleanCache, StateDb};
use og_infra_yara::YaraEngine;

use crate::EXIT_ERROR;
use crate::args::ScanOptions;
use crate::data::{load_installed, now, open_state, open_vault};

/// Exit code when at least one threat was found.
const EXIT_THREATS: u8 = 1;

#[derive(Default)]
struct Summary {
    scanned: u64,
    threats: u64,
    skipped: u64,
    /// Files, among the scanned ones, whose verdict came from the cache.
    cached: u64,
    excluded: u64,
    quarantined: u64,
}

/// What the scan does with the data folder, when one is given.
struct Store {
    state: Arc<StateDb>,
    quarantine: Option<QuarantineFile>,
}

/// Runs the scan and prints the results.
///
/// Threats go to standard output, one per line and tab-separated, so scripts
/// can read them. Skipped files and errors go to standard error.
pub fn run(options: &ScanOptions) -> ExitCode {
    let (scan_file, store) = match build(options) {
        Ok(built) => built,
        Err(message) => {
            eprintln!("og-cli: {message}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    if let Err(error) = std::fs::symlink_metadata(&options.target) {
        eprintln!("og-cli: {}: {error}", options.target.display());
        return ExitCode::from(EXIT_ERROR);
    }
    // Exclusions by location compare absolute paths. This does not resolve
    // links: the walk still refuses to follow them.
    let target = match std::path::absolute(&options.target) {
        Ok(target) => target,
        Err(error) => {
            eprintln!("og-cli: {}: {error}", options.target.display());
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let started = Instant::now();
    let mut summary = Summary::default();

    walk_files(&target, &mut |event| match event {
        WalkEvent::File(path) => match scan_file.execute(path) {
            Ok(report) => {
                summary.scanned += 1;
                summary.cached += u64::from(report.cached);
                if report.verdict.is_malicious() {
                    summary.threats += 1;
                    handle_threat(&report, path, store.as_ref(), &mut summary);
                }
            }
            Err(ScanFileError::Excluded(kind)) => {
                summary.excluded += 1;
                if !options.quiet {
                    eprintln!("EXCLUIDO\t{}\t{}", kind.as_str(), path.display());
                }
            }
            Err(error) => skip(&mut summary, options, path, &skip_reason(&error)),
        },
        WalkEvent::SkippedLink(path) => {
            skip(&mut summary, options, path, "enlace o union, no se sigue");
        }
        WalkEvent::Error { path, message } => skip(&mut summary, options, path, &message),
    });

    let line = format!(
        "Analizados: {}  Amenazas: {}  Omitidos: {}  En cache: {}  Excluidos: {}",
        summary.scanned, summary.threats, summary.skipped, summary.cached, summary.excluded
    );
    if let Some(store) = &store {
        let event = EventData {
            file_path: Some(target.display().to_string()),
            action: Some("scan_finished".to_owned()),
            details: Some(format!("{line}  En cuarentena: {}", summary.quarantined)),
            ..EventData::new(now(), EventKind::Scan, Severity::Info)
        };
        if let Err(error) = store.state.record(&event) {
            eprintln!("og-cli: no se pudo registrar el analisis: {error}");
        }
    }
    println!("{line}  Tiempo: {:.1} s", started.elapsed().as_secs_f64());

    if summary.threats > 0 {
        ExitCode::from(EXIT_THREATS)
    } else {
        ExitCode::SUCCESS
    }
}

fn handle_threat(report: &FileReport, path: &Path, store: Option<&Store>, summary: &mut Summary) {
    let Some(detection) = report.verdict.primary() else {
        return;
    };
    // The author and the link of the rule follow the first four columns, so
    // scripts that read those keep working (HU-57: rule licences such as
    // DRL 1.1 require showing them).
    println!(
        "AMENAZA\t{}\t{}\t{}\t{}\t{}",
        detection.rule,
        report.sha256,
        path.display(),
        detection.author.as_deref().unwrap_or_default(),
        detection.reference.as_deref().unwrap_or_default()
    );

    let Some(store) = store else {
        return;
    };
    let Some(quarantine) = &store.quarantine else {
        // Recorded so the history shows it, even though nothing was done.
        let event = detection_event(path, &report.sha256, detection, "none", now());
        if let Err(error) = store.state.record(&event) {
            eprintln!("og-cli: no se pudo registrar la deteccion: {error}");
        }
        return;
    };

    let request = QuarantineRequest {
        path,
        sha256: &report.sha256,
        detection,
        // The command line has no way to ask for confirmation (AM-12).
        allow_system_path: false,
        at: now(),
    };
    match quarantine.execute(request) {
        Ok(id) => {
            summary.quarantined += 1;
            println!("CUARENTENA\t{}\t{}", id.0, path.display());
        }
        Err(error) => {
            let reason = quarantine_failure(&error);
            eprintln!("NO AISLADO\t{reason}\t{}", path.display());
            // A refused system file never reached the store, so its
            // detection is recorded here. Other failures record their own.
            if matches!(error, QuarantineError::SystemPath) {
                let event = detection_event(path, &report.sha256, detection, "none", now());
                let event = EventData {
                    details: Some(reason),
                    ..event
                };
                let _ = store.state.record(&event);
            }
        }
    }
}

fn quarantine_failure(error: &QuarantineError) -> String {
    match error {
        QuarantineError::SystemPath => {
            "esta en la carpeta Windows; no se aisla sin confirmacion".to_owned()
        }
        QuarantineError::Vault(VaultError::Changed) => {
            "el archivo cambio despues de analizarlo".to_owned()
        }
        QuarantineError::Vault(VaultError::NotRegularFile) => "no es un archivo normal".to_owned(),
        QuarantineError::Vault(error) => error.to_string(),
        QuarantineError::Store(error) => error.to_string(),
    }
}

/// Loads the signatures and assembles the use case. The error is a message
/// for the user.
fn build(options: &ScanOptions) -> Result<(ScanFile, Option<Store>), String> {
    let state = options.data_dir.as_deref().map(open_state).transpose()?;

    let (engine, blocklist, signatures) = match (&options.rules, &options.data_dir, &state) {
        (Some(rules), _, _) => signatures_from_files(rules, options.hashes.as_deref())?,
        (None, Some(data_dir), Some(state)) => {
            let (version, loaded) = load_installed(data_dir, state)?;
            println!(
                "Firmas instaladas: version {} ({} reglas)",
                version.version, version.rules_count
            );
            (loaded.engine, loaded.blocklist, loaded.signature_set)
        }
        _ => return Err("faltan las reglas".to_owned()),
    };

    let mut scan_file = ScanFile::new(
        Arc::new(FsFileReader::new(options.max_size)),
        Arc::new(blocklist),
        Arc::new(engine),
    );

    let store = match (&options.data_dir, state) {
        (Some(data_dir), Some(state)) => {
            let exclusions = SharedExclusions::default();
            let manage = ManageExclusions::new(state.clone(), exclusions.clone())
                .map_err(|error| error.to_string())?;
            let rejected = manage.list().map_err(|error| error.to_string())?.rejected;
            if rejected > 0 {
                eprintln!(
                    "og-cli: AVISO: {rejected} exclusiones guardadas no son validas y se ignoran"
                );
            }
            scan_file = scan_file.with_exclusions(exclusions);

            let quarantine = if options.quarantine {
                let vault = open_vault(data_dir)?;
                Some(QuarantineFile::new(vault, state.clone()))
            } else {
                None
            };
            Some(Store { state, quarantine })
        }
        _ => None,
    };

    let Some(cache_path) = &options.cache else {
        return Ok((scan_file, store));
    };

    let opened = SqliteCleanCache::open(cache_path)
        .map_err(|error| format!("{}: {error}", cache_path.display()))?;
    if opened.recreated && !options.quiet {
        eprintln!(
            "og-cli: la cache {} no se podia usar y se ha creado de nuevo",
            cache_path.display()
        );
    }
    // Entries of other signature sets can never match again.
    let _ = opened.cache.purge_stale(&signatures);

    Ok((
        scan_file.with_cache(Arc::new(opened.cache), signatures),
        store,
    ))
}

/// Compiles rules from files and reads a hash list, if given.
fn signatures_from_files(
    rules: &Path,
    hashes: Option<&Path>,
) -> Result<(YaraEngine, MemoryHashBlocklist, SignatureSetId), String> {
    let sources = load_rule_sources(rules).map_err(|error| error.to_string())?;
    let engine = YaraEngine::from_sources(sources.iter().map(|source| source.text.as_str()))
        .map_err(|error| format!("las reglas YARA no compilan\n{error}"))?;

    let hash_list = match hashes {
        Some(path) => {
            std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?
        }
        None => String::new(),
    };
    let blocklist = MemoryHashBlocklist::parse(&hash_list).map_err(|error| error.to_string())?;

    // The fingerprint covers everything that can change a verdict, so a
    // verdict cached with other rules or another hash list is not reused.
    let signatures = signature_set_id(
        sources
            .iter()
            .map(|source| source.text.as_bytes())
            .chain([hash_list.as_bytes()]),
    );
    Ok((engine, blocklist, signatures))
}

fn skip(summary: &mut Summary, options: &ScanOptions, path: &Path, reason: &str) {
    summary.skipped += 1;
    if !options.quiet {
        eprintln!("OMITIDO\t{reason}\t{}", path.display());
    }
}

fn skip_reason(error: &ScanFileError) -> String {
    match error {
        ScanFileError::Read(ReadError::TooLarge { size, .. }) => {
            format!("supera el tamano maximo ({} MB)", size / (1024 * 1024))
        }
        ScanFileError::Read(ReadError::NotRegularFile) => "no es un archivo normal".to_owned(),
        ScanFileError::Read(ReadError::NotLocal) => {
            "el contenido no esta en este equipo".to_owned()
        }
        ScanFileError::Read(ReadError::Io(message)) => message.clone(),
        ScanFileError::Scan(ScanError::Timeout) => "tiempo de analisis agotado".to_owned(),
        ScanFileError::Scan(ScanError::Engine(message)) => message.clone(),
        ScanFileError::Excluded(kind) => format!("excluido por {}", kind.as_str()),
    }
}
