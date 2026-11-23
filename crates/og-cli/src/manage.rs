//! Commands that read or change what is stored in the data folder:
//! exclusions, the event history and the quarantine.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::process::ExitCode;

use og_application::{
    DeleteQuarantined, ManageExclusions, ManageExclusionsError, SharedExclusions, export_events_csv,
};
use og_domain::{EventLog, QuarantineStore};

use crate::EXIT_ERROR;
use crate::args::{EventsOptions, ExclusionCommand, QuarantineCommand};
use crate::data::{actor, now, open_state, open_vault};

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
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            event.id.0,
            data.occurred_at,
            data.kind.as_str(),
            data.severity.as_str(),
            field(&data.action),
            field(&data.threat_name),
            field(&data.file_path),
            field(&data.details)
        );
    }
    let _ = writeln!(stdout, "Mostrados: {} de {}", page.events.len(), page.total);
    Ok(())
}

pub fn quarantine(data_dir: &Path, command: &QuarantineCommand) -> ExitCode {
    report(run_quarantine(data_dir, command))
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
    }
}
