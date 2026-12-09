//! Requests to the running service through its pipe (HU-17, HU-18).
//!
//! The interface runs these commands elevated, through UAC, for the
//! operations that change the protection: this is its elevated helper.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use og_domain::{EventData, EventKind, SETTING_UPDATE_URL, SettingStore, Severity};
use og_infra_ipc::{ClientError, PipeClient, ServerCheck};
use og_infra_update::SourceUrl;
use og_proto::{
    AddExclusion, CheckForUpdates, ControlScan, DeleteQuarantined, ErrorCode, GetScanProgress,
    GetStatus, RemoveExclusion, ScanProgress, StartScan, UpdateOutcome, request, response,
};

use crate::EXIT_ERROR;
use crate::args::ServiceCommand;
use crate::data::{actor, now, open_state};

/// Exit code when the service refused for lack of an elevated
/// administrator, so the interface can ask for elevation.
const EXIT_NOT_AUTHORIZED: u8 = 3;

/// The service the command line trusts: `og-service.exe` in its own folder,
/// where the installer puts both.
fn expected_server() -> ServerCheck {
    // Debug builds may skip the check, so their tests can serve the pipe
    // from the test process. A release build always checks.
    if cfg!(debug_assertions) && std::env::var_os("OG_CLI_TRUST_ANY_SERVER").is_some() {
        return ServerCheck::Any;
    }
    let path = std::env::current_exe()
        .map(|exe| exe.with_file_name("og-service.exe"))
        .unwrap_or_else(|_| PathBuf::from("og-service.exe"));
    ServerCheck::Image(path)
}

pub fn run(pipe: &str, command: &ServiceCommand) -> ExitCode {
    let mut client = match PipeClient::connect(pipe, &expected_server()) {
        Ok(client) => client,
        Err(error) => {
            eprintln!("og-cli: {}", client_message(&error));
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let body = match command {
        ServiceCommand::Status => request::Body::GetStatus(GetStatus {}),
        ServiceCommand::CheckForUpdates => request::Body::CheckForUpdates(CheckForUpdates {}),
        ServiceCommand::AddExclusion { kind, value, note } => {
            request::Body::AddExclusion(AddExclusion {
                kind: kind.as_str().to_owned(),
                value: value.clone(),
                note: note.clone(),
            })
        }
        ServiceCommand::RemoveExclusion(id) => {
            request::Body::RemoveExclusion(RemoveExclusion { id: id.0 })
        }
        ServiceCommand::DeleteQuarantined(id) => {
            request::Body::DeleteQuarantined(DeleteQuarantined { id: id.0 })
        }
        ServiceCommand::StartScan { kind, paths } => request::Body::StartScan(StartScan {
            kind: kind.as_str().to_owned(),
            paths: paths.clone(),
        }),
        ServiceCommand::ControlScan(action) => request::Body::ControlScan(ControlScan {
            action: action.clone(),
        }),
        ServiceCommand::ScanProgress => request::Body::GetScanProgress(GetScanProgress {}),
    };

    match client.call(body) {
        Ok(response::Body::Error(failure)) => {
            eprintln!(
                "og-cli: el servicio rechazo la peticion: {}",
                failure.message
            );
            if failure.code() == ErrorCode::NotAuthorized {
                eprintln!("og-cli: ejecuta el comando en una consola de administrador");
                ExitCode::from(EXIT_NOT_AUTHORIZED)
            } else {
                ExitCode::from(EXIT_ERROR)
            }
        }
        Ok(body) => {
            print(&body);
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("og-cli: {}", client_message(&error));
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn client_message(error: &ClientError) -> String {
    match error {
        ClientError::NotRunning => "el servicio de OxideGuard no esta en marcha".to_owned(),
        ClientError::WrongServer(path) => format!(
            "el canal del servicio lo sirve {}, que no es og-service.exe de esta carpeta; \
             no se le envia nada",
            path.display()
        ),
        other => other.to_string(),
    }
}

fn print(body: &response::Body) {
    match body {
        response::Body::Status(status) => {
            println!("Servicio: version {}", status.service_version);
            match &status.signatures {
                Some(signatures) => println!(
                    "Firmas: version {} ({} reglas), publicadas {}, hace {} dias{}",
                    signatures.version,
                    signatures.rules_count,
                    signatures.published_at,
                    signatures.age_days,
                    if signatures.stale { " (ANTIGUAS)" } else { "" }
                ),
                None => println!("Firmas: no hay firmas cargadas"),
            }
            println!(
                "Proteccion en tiempo real: {}",
                if status.real_time_protection {
                    "activa"
                } else {
                    "no disponible"
                }
            );
            println!(
                "Ultimo analisis: {}",
                status.last_scan_at.as_deref().unwrap_or("ninguno")
            );
            println!("En cuarentena: {}", status.quarantined_items);
            println!(
                "Vigilancia desde el inicio del servicio: {} cambios de archivos, {} programas iniciados",
                status.monitored_file_changes, status.monitored_process_starts
            );
        }
        response::Body::Update(result) => match result.outcome() {
            UpdateOutcome::Installed => {
                println!(
                    "Firmas actualizadas a la version {}",
                    result.version.unwrap_or_default()
                );
            }
            UpdateOutcome::UpToDate => println!("Las firmas estan al dia"),
            UpdateOutcome::NotConfigured => {
                println!("No hay direccion de actualizaciones configurada");
            }
            UpdateOutcome::Failed | UpdateOutcome::Unspecified => println!(
                "La actualizacion fallo: {}",
                result.message.as_deref().unwrap_or("motivo desconocido")
            ),
        },
        response::Body::Exclusion(exclusion) => println!(
            "Exclusion {} anadida: {} {}",
            exclusion.id, exclusion.kind, exclusion.value
        ),
        response::Body::Done(_) => println!("Hecho"),
        response::Body::Scan(scan) => print_scan(scan),
        other => println!("{other:?}"),
    }
}

/// Sets or clears the update address in the data folder (HU-15).
pub fn set_update_url(data_dir: &Path, url: Option<&str>) -> ExitCode {
    let url = match url.map(SourceUrl::parse).transpose() {
        Ok(url) => url,
        Err(error) => {
            eprintln!("og-cli: direccion no valida: {error}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let state = match open_state(data_dir) {
        Ok(state) => state,
        Err(message) => {
            eprintln!("og-cli: {message}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let text = url.as_ref().map(ToString::to_string);
    // Where signatures come from decides what the service trusts to scan
    // with, so the change is recorded as a warning.
    let audit = EventData {
        actor: Some(actor()),
        action: Some("setting_changed".to_owned()),
        details: Some(format!(
            "{SETTING_UPDATE_URL}: {}",
            text.as_deref().unwrap_or("(none)")
        )),
        ..EventData::new(now(), EventKind::Config, Severity::Warning)
    };
    match state.set_setting(SETTING_UPDATE_URL, text.as_deref(), now(), &audit) {
        Ok(()) => {
            match &text {
                Some(url) => println!("Direccion de actualizaciones: {url}"),
                None => println!("Direccion de actualizaciones eliminada"),
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("og-cli: {error}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn print_scan(scan: &ScanProgress) {
    let kind = match scan.kind.as_str() {
        "quick" => "rapido",
        "full" => "completo",
        _ => "personalizado",
    };
    let status = match scan.status.as_str() {
        "running" => "en curso",
        "paused" => "en pausa",
        "done" => "terminado",
        "cancelled" => "cancelado",
        _ => "interrumpido",
    };
    println!("Escaneo {} {kind}: {status}", scan.job_id);
    println!(
        "Analizados: {}  Omitidos: {}  Amenazas: {}  Tiempo: {} s",
        scan.files_scanned, scan.files_skipped, scan.threats_found, scan.elapsed_seconds
    );
    if let Some(path) = &scan.current_path {
        println!("Archivo actual: {path}");
    }
}
