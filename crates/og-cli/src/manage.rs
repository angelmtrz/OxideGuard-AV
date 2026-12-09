//! Commands that read or change what is stored in the data folder:
//! exclusions, the event history, the quarantine and the signatures.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use og_application::{
    DeleteQuarantined, ManageExclusions, ManageExclusionsError, RestoreQuarantined,
    RestoreQuarantinedError, RestoreRequest, SharedExclusions, UpdateError, UpdateSignatures,
    export_events_csv,
};
use og_domain::{
    EventLog, ExclusionKind, InstallError, QuarantineId, QuarantineStore, SignatureVersionStore,
    VaultError,
};
use og_infra_sqlite::StateDb;

use crate::EXIT_ERROR;
use crate::args::{EventsOptions, ExclusionCommand, QuarantineCommand};
use crate::data::{actor, now, open_state, open_vault, signature_folder};

/// Largest package file read, the same limit the package format sets.
const MAX_PACKAGE_SIZE: u64 = 512 * 1024 * 1024;

fn report(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("og-cli: {message}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

pub fn exclusions(data_dir: &Path, command: &ExclusionCommand) -> ExitCode {
    report(run_exclusions(data_dir, command))
}

fn run_exclusions(data_dir: &Path, command: &ExclusionCommand) -> Result<(), String> {
    let state = open_state(data_dir)?;
    let manage = ManageExclusions::new(state, SharedExclusions::default())
        .map_err(|error| error.to_string())?;

    match command {
        ExclusionCommand::List => {
            let listing = manage.list().map_err(|error| error.to_string())?;
            for stored in &listing.exclusions {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    stored.id.0,
                    stored.exclusion.kind().as_str(),
                    stored.exclusion.value(),
                    stored.created_at,
                    stored.created_by,
                    stored.note.as_deref().unwrap_or_default()
                );
            }
            if listing.rejected > 0 {
                eprintln!(
                    "og-cli: AVISO: {} exclusiones guardadas no son validas y se ignoran; \
                     la base de datos pudo ser modificada por otro programa",
                    listing.rejected
                );
            }
            Ok(())
        }
        ExclusionCommand::Add { kind, value, note } => {
            let stored = manage
                .add(*kind, value, note.as_deref(), &actor(), now())
                .map_err(exclusion_message)?;
            println!(
                "Exclusion {} anadida: {} {}",
                stored.id.0,
                stored.exclusion.kind().as_str(),
                stored.exclusion.value()
            );
            Ok(())
        }
        ExclusionCommand::Remove(id) => {
            let removed = manage
                .remove(*id, &actor(), now())
                .map_err(exclusion_message)?;
            println!(
                "Exclusion {} eliminada: {} {}",
                removed.id.0,
                removed.exclusion.kind().as_str(),
                removed.exclusion.value()
            );
            Ok(())
        }
    }
}

fn exclusion_message(error: ManageExclusionsError) -> String {
    match error {
        ManageExclusionsError::Rejected(og_domain::ExclusionError::Invalid(reason)) => {
            format!("exclusion no valida: {reason}")
        }
        ManageExclusionsError::Rejected(og_domain::ExclusionError::TooBroad(reason)) => {
            format!("exclusion demasiado amplia, se rechaza: {reason}")
        }
        ManageExclusionsError::Duplicate(id) => {
            format!("ya existe la misma exclusion con el identificador {}", id.0)
        }
        ManageExclusionsError::NotFound => "no existe una exclusion con ese identificador".into(),
        ManageExclusionsError::Store(error) => error.to_string(),
    }
}

pub fn events(options: &EventsOptions) -> ExitCode {
    report(run_events(options))
}

fn run_events(options: &EventsOptions) -> Result<(), String> {
    let state = open_state(&options.data_dir)?;

    if let Some(path) = &options.csv {
        let file = File::create(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut out = BufWriter::new(file);
        let written = export_events_csv(state.as_ref(), &options.filter, &mut out)
            .map_err(|error| error.to_string())?;
        println!("{written} eventos exportados a {}", path.display());
        return Ok(());
    }

    let page = state
        .query(&options.filter, None, options.limit)
        .map_err(|error| error.to_string())?;
    let mut stdout = std::io::stdout().lock();
    for event in &page.events {
        let data = &event.data;
        // Tabs and line breaks inside a field would break the columns.
        let field = |value: &Option<String>| {
            value
                .as_deref()
                .unwrap_or_default()
                .replace(['\t', '\r', '\n'], " ")
        };
        let _ = writeln!(
            stdout,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            event.id.0,
            data.occurred_at,
            data.kind.as_str(),
            data.severity.as_str(),
            field(&data.action),
            field(&data.threat_name),
            field(&data.file_path),
            field(&data.details),
            field(&data.rule_author),
            field(&data.rule_reference)
        );
    }
    let _ = writeln!(stdout, "Mostrados: {} de {}", page.events.len(), page.total);
    Ok(())
}

pub fn quarantine(data_dir: &Path, command: &QuarantineCommand) -> ExitCode {
    if let QuarantineCommand::Restore {
        id,
        to,
        exclude_hash,
    } = command
    {
        let result = open_state(data_dir)
            .map_err(RestoreFailure::from)
            .and_then(|state| restore(data_dir, state, *id, to.as_deref(), *exclude_hash));
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(failure) => {
                eprintln!("og-cli: {}", failure.message);
                ExitCode::from(failure.code)
            }
        };
    }
    report(run_quarantine(data_dir, command))
}

/// Exit code of a restore whose destination exists or has no folder: the
/// interface then asks for another place (CU-03 A2).
const EXIT_DESTINATION: u8 = 4;
/// Exit code of a restore whose copy is damaged (CU-03 A3).
const EXIT_CORRUPT: u8 = 5;

struct RestoreFailure {
    code: u8,
    message: String,
}

impl From<String> for RestoreFailure {
    fn from(message: String) -> Self {
        Self {
            code: EXIT_ERROR,
            message,
        }
    }
}

fn run_quarantine(data_dir: &Path, command: &QuarantineCommand) -> Result<(), String> {
    let state = open_state(data_dir)?;
    match command {
        QuarantineCommand::List => {
            let items = state.list().map_err(|error| error.to_string())?;
            for item in &items {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    item.id.0,
                    item.status.as_str(),
                    item.quarantined_at,
                    item.threat_name,
                    item.sha256,
                    item.original_path
                );
            }
            Ok(())
        }
        QuarantineCommand::Delete(id) => {
            let vault = open_vault(data_dir)?;
            let item = DeleteQuarantined::new(vault, state)
                .execute(*id, Some(&actor()), now())
                .map_err(|error| match error {
                    og_application::DeleteQuarantinedError::NotFound => {
                        "no existe un elemento de cuarentena con ese identificador".to_owned()
                    }
                    og_application::DeleteQuarantinedError::NotInQuarantine(status) => {
                        format!("el elemento ya no esta en cuarentena: {}", status.as_str())
                    }
                    other => other.to_string(),
                })?;
            println!(
                "Eliminado definitivamente: {} ({})",
                item.original_path, item.threat_name
            );
            Ok(())
        }
        // Handled by `quarantine`, which gives it its own exit codes.
        QuarantineCommand::Restore { .. } => {
            drop(state);
            Err("restore is handled separately".to_owned())
        }
    }
}

/// HU-12. Restoring puts a detected file back, so it needs an elevated
/// administrator. The file is written by this process, so with the identity
/// of whoever asked, never with the service's.
fn restore(
    data_dir: &Path,
    state: Arc<StateDb>,
    id: QuarantineId,
    to: Option<&Path>,
    exclude_hash: bool,
) -> Result<(), RestoreFailure> {
    if !og_infra_windows::is_elevated() {
        return Err(RestoreFailure::from(
            "restaurar un archivo requiere una consola de administrador (ejecutar como \
             administrador)"
                .to_owned(),
        ));
    }
    let destination = to
        .map(std::path::absolute)
        .transpose()
        .map_err(|error| format!("--to: {error}"))?;

    let vault = open_vault(data_dir)?;
    let actor = actor();
    let restored = RestoreQuarantined::new(vault, state.clone())
        .execute(RestoreRequest {
            id,
            destination: destination.as_deref(),
            actor: &actor,
            at: now(),
        })
        .map_err(|error| {
            let (code, message) = match error {
                RestoreQuarantinedError::NotFound => (
                    EXIT_ERROR,
                    "no existe un elemento de cuarentena con ese identificador".to_owned(),
                ),
                RestoreQuarantinedError::NotInQuarantine(status) => (
                    EXIT_ERROR,
                    format!("el elemento ya no esta en cuarentena: {}", status.as_str()),
                ),
                RestoreQuarantinedError::Vault(VaultError::DestinationExists) => (
                    EXIT_DESTINATION,
                    "ya existe un archivo en el destino; elige otro con --to".to_owned(),
                ),
                RestoreQuarantinedError::Vault(VaultError::MissingFolder) => (
                    EXIT_DESTINATION,
                    "la carpeta de destino no existe; elige otra con --to".to_owned(),
                ),
                RestoreQuarantinedError::Vault(VaultError::UnsafeDestination) => (
                    EXIT_ERROR,
                    "la ruta de destino atraviesa un enlace o una union, o no es absoluta; \
                     se rechaza por seguridad"
                        .to_owned(),
                ),
                RestoreQuarantinedError::Vault(VaultError::Corrupt) => (
                    EXIT_CORRUPT,
                    "la copia en cuarentena esta danada y no se puede recuperar; \
                     el elemento queda marcado como irrecuperable"
                        .to_owned(),
                ),
                other => (EXIT_ERROR, other.to_string()),
            };
            RestoreFailure { code, message }
        })?;

    println!(
        "Restaurado: {} ({})",
        restored.destination.display(),
        restored.item.threat_name
    );
    if !restored.copy_removed {
        eprintln!("og-cli: AVISO: no se pudo borrar la copia de la cuarentena");
    }

    if exclude_hash {
        let manage = ManageExclusions::new(state, SharedExclusions::default())
            .map_err(|error| error.to_string())?;
        let note = format!("restaurado de cuarentena: {}", restored.item.threat_name);
        match manage.add(
            ExclusionKind::Hash,
            &restored.item.sha256.to_string(),
            Some(&note),
            &actor,
            now(),
        ) {
            Ok(stored) => println!("Hash excluido (exclusion {})", stored.id.0),
            Err(ManageExclusionsError::Duplicate(id)) => {
                println!("El hash ya estaba excluido (exclusion {})", id.0);
            }
            Err(error) => return Err(RestoreFailure::from(exclusion_message(error))),
        }
    } else {
        println!("Aviso: se volvera a detectar en el proximo analisis salvo que excluyas su hash");
    }
    Ok(())
}

pub fn update(data_dir: &Path, package: &Path) -> ExitCode {
    report(run_update(data_dir, package))
}

fn run_update(data_dir: &Path, package_path: &Path) -> Result<(), String> {
    let state = open_state(data_dir)?;
    let folder = signature_folder(data_dir)?;
    let size = fs::metadata(package_path)
        .map_err(|error| format!("{}: {error}", package_path.display()))?
        .len();
    if size > MAX_PACKAGE_SIZE {
        return Err(format!(
            "{}: el paquete es demasiado grande",
            package_path.display()
        ));
    }
    let package =
        fs::read(package_path).map_err(|error| format!("{}: {error}", package_path.display()))?;

    let installed = UpdateSignatures::new(Arc::new(folder), state.clone(), state)
        .execute(&package, now())
        .map_err(|error| match error {
            UpdateError::NotNewer { offered, active } => format!(
                "la version {offered} no es posterior a la instalada ({active}); no se instala"
            ),
            UpdateError::Install(InstallError::Rejected(reason)) => {
                format!("paquete rechazado: {reason}")
            }
            UpdateError::Install(InstallError::Compile(reason)) => {
                format!(
                    "las reglas del paquete no compilan; se mantiene la version anterior\n{reason}"
                )
            }
            other => other.to_string(),
        })?;

    println!(
        "Firmas actualizadas: version {} ({} reglas), publicada {}",
        installed.version, installed.rules_count, installed.published_at
    );
    Ok(())
}

pub fn signatures(data_dir: &Path) -> ExitCode {
    report(run_signatures(data_dir))
}

fn run_signatures(data_dir: &Path) -> Result<(), String> {
    let state = open_state(data_dir)?;
    match state.active().map_err(|error| error.to_string())? {
        Some(version) => println!(
            "Version {} ({} reglas), publicada {}, instalada {}",
            version.version, version.rules_count, version.published_at, version.installed_at
        ),
        None => println!("No hay firmas instaladas"),
    }
    Ok(())
}
