//! The commands the window's script can call. Each one opens its own
//! connection to the service, checks who serves the pipe, sends one request
//! and turns the answer into what the script expects (`ui/src/api.ts`).

use std::path::PathBuf;

use og_infra_ipc::{ClientError, PipeClient, ServerCheck};
use og_proto::{
    CheckForUpdates, ErrorCode, GetStatus, ListEvents, ListExclusions, ListQuarantine,
    UpdateOutcome, request, response,
};
use serde::Serialize;

/// What the script receives when a command fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UiError {
    /// `no_service`, `wrong_server`, `not_authorized`, `cancelled` or
    /// `failed`.
    kind: &'static str,
    message: String,
}

impl UiError {
    fn new(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// A debug build may take the value from the environment, to run against a
/// service started by hand. A release build always uses `default`.
fn dev_override(variable: &str) -> Option<String> {
    if cfg!(debug_assertions) {
        std::env::var(variable).ok()
    } else {
        None
    }
}

fn pipe_name() -> String {
    dev_override("OG_UI_PIPE").unwrap_or_else(|| og_proto::PIPE_NAME.to_owned())
}

/// A program installed next to this one.
fn sibling(name: &str, variable: &str) -> PathBuf {
    if let Some(path) = dev_override(variable) {
        return PathBuf::from(path);
    }
    std::env::current_exe()
        .map(|exe| exe.with_file_name(name))
        .unwrap_or_else(|_| PathBuf::from(name))
}

/// HU-20: only the installed service is trusted to answer.
fn expected_service() -> ServerCheck {
    ServerCheck::Image(sibling("og-service.exe", "OG_UI_SERVICE_PATH"))
}

fn client_error(error: ClientError) -> UiError {
    match error {
        ClientError::NotRunning => {
            UiError::new("no_service", format!("no existe el canal {}", pipe_name()))
        }
        ClientError::WrongServer(path) => UiError::new(
            "wrong_server",
            format!("el canal lo sirve {}", path.display()),
        ),
        other => UiError::new("failed", other.to_string()),
    }
}

fn service_error(failure: &og_proto::Failure) -> UiError {
    let kind = match failure.code() {
        ErrorCode::NotAuthorized => "not_authorized",
        _ => "failed",
    };
    UiError::new(kind, failure.message.clone())
}

/// Sends one request on a thread where blocking is allowed.
async fn call(body: request::Body) -> Result<response::Body, UiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut client =
            PipeClient::connect(&pipe_name(), &expected_service()).map_err(client_error)?;
        match client.call(body).map_err(client_error)? {
            response::Body::Error(failure) => Err(service_error(&failure)),
            body => Ok(body),
        }
    })
    .await
    .map_err(|error| UiError::new("failed", error.to_string()))?
}

fn unexpected(body: &response::Body) -> UiError {
    UiError::new(
        "failed",
        format!("respuesta inesperada del servicio: {body:?}"),
    )
}

#[derive(Debug, Serialize)]
pub struct SignatureInfo {
    version: u64,
    published_at: String,
    rules_count: u64,
    age_days: u64,
    stale: bool,
}

#[derive(Debug, Serialize)]
pub struct ServiceStatus {
    service_version: String,
    signatures: Option<SignatureInfo>,
    real_time_protection: bool,
    last_scan_at: Option<String>,
    quarantined_items: u64,
}

#[tauri::command]
pub async fn status() -> Result<ServiceStatus, UiError> {
    match call(request::Body::GetStatus(GetStatus {})).await? {
        response::Body::Status(status) => Ok(ServiceStatus {
            service_version: status.service_version,
            signatures: status.signatures.map(|signatures| SignatureInfo {
                version: signatures.version,
                published_at: signatures.published_at,
                rules_count: signatures.rules_count,
                age_days: signatures.age_days,
                stale: signatures.stale,
            }),
            real_time_protection: status.real_time_protection,
            last_scan_at: status.last_scan_at,
            quarantined_items: status.quarantined_items,
        }),
        other => Err(unexpected(&other)),
    }
}

#[derive(Debug, Serialize)]
pub struct EventItem {
    id: i64,
    occurred_at: String,
    kind: String,
    severity: String,
    file_path: Option<String>,
    threat_name: Option<String>,
    action: Option<String>,
    details: Option<String>,
    rule_author: Option<String>,
    rule_reference: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EventPage {
    events: Vec<EventItem>,
    total: u64,
}

#[tauri::command]
pub async fn events(limit: u32) -> Result<EventPage, UiError> {
    let request = request::Body::ListEvents(ListEvents {
        limit,
        ..ListEvents::default()
    });
    match call(request).await? {
        response::Body::Events(page) => Ok(EventPage {
            events: page
                .events
                .into_iter()
                .map(|event| EventItem {
                    id: event.id,
                    occurred_at: event.occurred_at,
                    kind: event.kind,
                    severity: event.severity,
                    file_path: event.file_path,
                    threat_name: event.threat_name,
                    action: event.action,
                    details: event.details,
                    rule_author: event.rule_author,
                    rule_reference: event.rule_reference,
                })
                .collect(),
            total: page.total,
        }),
        other => Err(unexpected(&other)),
    }
}

#[derive(Debug, Serialize)]
pub struct QuarantineItem {
    id: i64,
    original_path: String,
    threat_name: String,
    status: String,
    quarantined_at: String,
    file_size: u64,
}

#[tauri::command]
pub async fn quarantine() -> Result<Vec<QuarantineItem>, UiError> {
    match call(request::Body::ListQuarantine(ListQuarantine {})).await? {
        response::Body::Quarantine(list) => Ok(list
            .items
            .into_iter()
            .map(|item| QuarantineItem {
                id: item.id,
                original_path: item.original_path,
                threat_name: item.threat_name,
                status: item.status,
                quarantined_at: item.quarantined_at,
                file_size: item.file_size,
            })
            .collect()),
        other => Err(unexpected(&other)),
    }
}

#[derive(Debug, Serialize)]
pub struct ExclusionItem {
    id: i64,
    kind: String,
    value: String,
    note: Option<String>,
    created_by: String,
    created_at: String,
}

#[derive(Debug, Serialize)]
pub struct ExclusionList {
    items: Vec<ExclusionItem>,
    rejected: u32,
}

#[tauri::command]
pub async fn exclusions() -> Result<ExclusionList, UiError> {
    match call(request::Body::ListExclusions(ListExclusions {})).await? {
        response::Body::Exclusions(list) => Ok(ExclusionList {
            items: list
                .items
                .into_iter()
                .map(|item| ExclusionItem {
                    id: item.id,
                    kind: item.kind,
                    value: item.value,
                    note: item.note,
                    created_by: item.created_by,
                    created_at: item.created_at,
                })
                .collect(),
            rejected: list.rejected,
        }),
        other => Err(unexpected(&other)),
    }
}

#[derive(Debug, Serialize)]
pub struct UpdateCheck {
    outcome: &'static str,
    version: Option<u64>,
    message: Option<String>,
}

#[tauri::command]
pub async fn check_for_updates() -> Result<UpdateCheck, UiError> {
    match call(request::Body::CheckForUpdates(CheckForUpdates {})).await? {
        response::Body::Update(result) => Ok(UpdateCheck {
            outcome: match result.outcome() {
                UpdateOutcome::Installed => "installed",
                UpdateOutcome::UpToDate => "up_to_date",
                UpdateOutcome::NotConfigured => "not_configured",
                UpdateOutcome::Failed | UpdateOutcome::Unspecified => "failed",
            },
            version: result.version,
            message: result.message,
        }),
        other => Err(unexpected(&other)),
    }
}

/// Exit code of `og-cli service` when the service asks for an elevated
/// administrator.
const CLI_NOT_AUTHORIZED: u32 = 3;

/// HU-18: operations that change the protection run in the elevated
/// helper, `og-cli service`, after Windows asks the user (UAC). The window
/// itself never runs elevated.
async fn elevated(args: Vec<String>) -> Result<(), UiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut all: Vec<String> = vec!["service".to_owned()];
        all.extend(args);
        all.extend(["--pipe".to_owned(), pipe_name()]);
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        let helper = sibling("og-cli.exe", "OG_UI_CLI_PATH");

        match og_infra_windows::run_elevated(&helper, &all) {
            Ok(0) => Ok(()),
            Ok(CLI_NOT_AUTHORIZED) => Err(UiError::new(
                "not_authorized",
                "el servicio no aceptó el permiso de administrador",
            )),
            Ok(code) => Err(UiError::new(
                "failed",
                format!("la operación falló (código {code}); el motivo está en el historial"),
            )),
            Err(error) if error.raw_os_error() == Some(og_infra_windows::ERROR_CANCELLED) => {
                Err(UiError::new("cancelled", "no se concedió el permiso"))
            }
            Err(error) => Err(UiError::new("failed", error.to_string())),
        }
    })
    .await
    .map_err(|error| UiError::new("failed", error.to_string()))?
}

#[tauri::command]
pub async fn add_exclusion(
    kind: String,
    value: String,
    note: Option<String>,
) -> Result<(), UiError> {
    let mut args = vec!["exclusions".to_owned(), "add".to_owned(), kind, value];
    if let Some(note) = note.filter(|note| !note.trim().is_empty()) {
        args.extend(["--note".to_owned(), note]);
    }
    elevated(args).await
}

#[tauri::command]
pub async fn remove_exclusion(id: i64) -> Result<(), UiError> {
    elevated(vec![
        "exclusions".to_owned(),
        "remove".to_owned(),
        id.to_string(),
    ])
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_service_and_an_impostor_are_told_apart() {
        assert_eq!(client_error(ClientError::NotRunning).kind, "no_service");
        assert_eq!(
            client_error(ClientError::WrongServer(PathBuf::from(r"C:\evil.exe"))).kind,
            "wrong_server"
        );
        assert_eq!(client_error(ClientError::Protocol("odd")).kind, "failed");
    }

    #[test]
    fn a_refusal_for_lack_of_elevation_is_its_own_kind() {
        let failure = og_proto::Failure {
            code: ErrorCode::NotAuthorized as i32,
            message: "elevated administrator needed".to_owned(),
        };

        assert_eq!(service_error(&failure).kind, "not_authorized");
    }

    #[test]
    fn errors_reach_the_script_in_the_expected_shape() {
        let error = UiError::new("no_service", "no existe el canal");

        // Mirrors `UiError` in ui/src/api.ts. Tauri serializes command
        // results as JSON.
        let json = serde_json::to_string(&error).unwrap();

        assert_eq!(
            json,
            r#"{"kind":"no_service","message":"no existe el canal"}"#
        );
    }

    #[test]
    fn the_installed_programs_are_looked_for_next_to_the_window() {
        let service = sibling("og-service.exe", "OG_UI_TEST_UNSET_VARIABLE");

        assert_eq!(service.file_name().unwrap(), "og-service.exe");
        assert_eq!(service.parent(), std::env::current_exe().unwrap().parent());
    }
}
