use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use og_application::{ScanFile, ScanFileError, signature_set_id};
use og_domain::{ReadError, ScanError};
use og_infra_fs::{FsFileReader, MemoryHashBlocklist, WalkEvent, load_rule_sources, walk_files};
use og_infra_sqlite::SqliteCleanCache;
use og_infra_yara::YaraEngine;

use crate::EXIT_ERROR;
use crate::args::ScanOptions;

/// Exit code when at least one threat was found.
const EXIT_THREATS: u8 = 1;

#[derive(Default)]
struct Summary {
    scanned: u64,
    threats: u64,
    skipped: u64,
    /// Files, among the scanned ones, whose verdict came from the cache.
    cached: u64,
}

/// Runs the scan and prints the results.
///
/// Threats go to standard output, one per line and tab-separated, so scripts
/// can read them. Skipped files and errors go to standard error.
pub fn run(options: &ScanOptions) -> ExitCode {
    let scan_file = match build_scanner(options) {
        Ok(scan_file) => scan_file,
        Err(message) => {
            eprintln!("og-cli: {message}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    if let Err(error) = std::fs::symlink_metadata(&options.target) {
        eprintln!("og-cli: {}: {error}", options.target.display());
        return ExitCode::from(EXIT_ERROR);
    }

    let started = Instant::now();
    let mut summary = Summary::default();

    walk_files(&options.target, &mut |event| match event {
        WalkEvent::File(path) => match scan_file.execute(path) {
            Ok(report) => {
                summary.scanned += 1;
                summary.cached += u64::from(report.cached);
                if let Some(threat) = report.verdict.threat_name() {
                    summary.threats += 1;
                    println!("AMENAZA\t{threat}\t{}\t{}", report.sha256, path.display());
                }
            }
            Err(error) => skip(&mut summary, options, path, &skip_reason(&error)),
        },
        WalkEvent::SkippedLink(path) => {
            skip(&mut summary, options, path, "enlace o union, no se sigue");
        }
        WalkEvent::Error { path, message } => skip(&mut summary, options, path, &message),
    });

    println!(
        "Analizados: {}  Amenazas: {}  Omitidos: {}  En cache: {}  Tiempo: {:.1} s",
        summary.scanned,
        summary.threats,
        summary.skipped,
        summary.cached,
        started.elapsed().as_secs_f64()
    );

    if summary.threats > 0 {
        ExitCode::from(EXIT_THREATS)
    } else {
        ExitCode::SUCCESS
    }
}

/// Loads the signatures and assembles the use case. The error is a message
/// for the user.
fn build_scanner(options: &ScanOptions) -> Result<ScanFile, String> {
    let sources = load_rule_sources(&options.rules).map_err(|error| error.to_string())?;
    let engine = YaraEngine::from_sources(sources.iter().map(|source| source.text.as_str()))
        .map_err(|error| format!("las reglas YARA no compilan\n{error}"))?;

    let hash_list = match &options.hashes {
        Some(path) => {
            std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?
        }
        None => String::new(),
    };
    let blocklist = MemoryHashBlocklist::parse(&hash_list).map_err(|error| error.to_string())?;

    let scan_file = ScanFile::new(
        Arc::new(FsFileReader::new(options.max_size)),
        Arc::new(blocklist),
        Arc::new(engine),
    );

    let Some(cache_path) = &options.cache else {
        return Ok(scan_file);
    };

    // The fingerprint covers everything that can change a verdict, so a
    // verdict cached with other rules or another hash list is not reused.
    let signatures = signature_set_id(
        sources
            .iter()
            .map(|source| source.text.as_bytes())
            .chain([hash_list.as_bytes()]),
    );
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

    Ok(scan_file.with_cache(Arc::new(opened.cache), signatures))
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
    }
}
