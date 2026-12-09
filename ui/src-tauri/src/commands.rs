//! The commands the window's script can call. Each one opens its own
//! connection to the service, checks who serves the pipe, sends one request
//! and turns the answer into what the script expects (`ui/src/api.ts`).

use std::path::PathBuf;
use std::sync::Mutex;

use og_domain::{
    Event, EventData, EventFilter, EventId, EventKind, EventLog, EventPage as DomainPage, Severity,
    Sha256, StoreError, Timestamp,
};
use og_infra_ipc::{ClientError, PipeClient, ServerCheck};
use og_proto::{
    CheckForUpdates, ControlScan, ErrorCode, GetSettings, GetStatus, ListEvents, ListExclusions,
    ListQuarantine, ScanProgress, StartScan, UpdateOutcome, request, response,
};
use serde::{Deserialize, Serialize};

/// What the script receives when a command fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UiError {
    /// `no_service`, `wrong_server`, `not_authorized`, `cancelled`,
    /// `destination`, `corrupt` or `failed`.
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

/// The service's data folder, where an elevated restore works.
fn data_dir() -> PathBuf {
    if let Some(path) = dev_override("OG_UI_DATA_DIR") {
        return PathBuf::from(path);
    }
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("OxideGuard")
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

pub(crate) fn connect() -> Result<PipeClient, UiError> {
    PipeClient::connect(&pipe_name(), &expected_service()).map_err(client_error)
}

pub(crate) fn call_blocking(
    client: &mut PipeClient,
    body: request::Body,
) -> Result<response::Body, UiError> {
    match client.call(body).map_err(client_error)? {
        response::Body::Error(failure) => Err(service_error(&failure)),
        body => Ok(body),
    }
}

/// Sends one request on a thread where blocking is allowed.
async fn call(body: request::Body) -> Result<response::Body, UiError> {
    tauri::async_runtime::spawn_blocking(move || call_blocking(&mut connect()?, body))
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
pub struct ScanInfo {
    job_id: i64,
    kind: String,
    status: String,
    files_scanned: u64,
    files_skipped: u64,
    threats_found: u64,
    quarantined: Option<u64>,
    current_path: Option<String>,
    started_at: String,
    finished_at: Option<String>,
    elapsed_seconds: u64,
}

impl From<ScanProgress> for ScanInfo {
    fn from(scan: ScanProgress) -> Self {
        Self {
            job_id: scan.job_id,
            kind: scan.kind,
            status: scan.status,
            files_scanned: scan.files_scanned,
            files_skipped: scan.files_skipped,
            threats_found: scan.threats_found,
            quarantined: scan.quarantined,
            current_path: scan.current_path,
            started_at: scan.started_at,
            finished_at: scan.finished_at,
            elapsed_seconds: scan.elapsed_seconds,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ServiceStatus {
    service_version: String,
    signatures: Option<SignatureInfo>,
    real_time_protection: bool,
    last_scan_at: Option<String>,
    quarantined_items: u64,
    scan: Option<ScanInfo>,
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
            scan: status.scan.map(ScanInfo::from),
        }),
        other => Err(unexpected(&other)),
    }
}

/// Starts a quick or full scan. Custom scans need an administrator and go
/// through [`start_custom_scan`].
#[tauri::command]
pub async fn start_scan(kind: String) -> Result<ScanInfo, UiError> {
    if kind != "quick" && kind != "full" {
        return Err(UiError::new("failed", "tipo de escaneo no válido"));
    }
    let request = request::Body::StartScan(StartScan {
        kind,
        paths: Vec::new(),
    });
    match call(request).await? {
        response::Body::Scan(scan) => Ok(scan.into()),
        other => Err(unexpected(&other)),
    }
}

#[tauri::command]
pub async fn control_scan(action: String) -> Result<ScanInfo, UiError> {
    match call(request::Body::ControlScan(ControlScan { action })).await? {
        response::Body::Scan(scan) => Ok(scan.into()),
        other => Err(unexpected(&other)),
    }
}

/// The history filter, as the script sends it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct HistoryFilter {
    from: Option<String>,
    kind: Option<String>,
    severity: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EventItem {
    id: i64,
    occurred_at: String,
    kind: String,
    severity: String,
    file_path: Option<String>,
    sha256: Option<String>,
    threat_name: Option<String>,
    actor: Option<String>,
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

fn list_events(filter: &HistoryFilter, before_id: Option<i64>, limit: u32) -> request::Body {
    request::Body::ListEvents(ListEvents {
        from: filter.from.clone(),
        until: None,
        kind: filter.kind.clone(),
        severity: filter.severity.clone(),
        before_id,
        limit,
    })
}

/// One page of the history, newest first. `before_id` is the last event of
/// the previous page.
#[tauri::command]
pub async fn events(
    filter: Option<HistoryFilter>,
    before_id: Option<i64>,
    limit: u32,
) -> Result<EventPage, UiError> {
    let filter = filter.unwrap_or_default();
    match call(list_events(&filter, before_id, limit)).await? {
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
                    sha256: event.sha256,
                    threat_name: event.threat_name,
                    actor: event.actor,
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

/// The history as seen through the pipe, so the export of `og-application`
/// can read it page by page.
struct PipeHistory {
    client: Mutex<PipeClient>,
}

impl EventLog for PipeHistory {
    fn record(&self, _event: &EventData) -> Result<EventId, StoreError> {
        Err(StoreError("the window cannot write the history".to_owned()))
    }

    fn query(
        &self,
        filter: &EventFilter,
        before: Option<EventId>,
        limit: u32,
    ) -> Result<DomainPage, StoreError> {
        let request = request::Body::ListEvents(ListEvents {
            from: filter.from.map(|at| at.to_string()),
            until: filter.until.map(|at| at.to_string()),
            kind: filter.kind.map(|kind| kind.as_str().to_owned()),
            severity: filter.severity.map(|severity| severity.as_str().to_owned()),
            before_id: before.map(|id| id.0),
            limit,
        });
        let mut client = self
            .client
            .lock()
            .map_err(|_| StoreError("connection lost".to_owned()))?;
        let page = match call_blocking(&mut client, request) {
            Ok(response::Body::Events(page)) => page,
            Ok(other) => return Err(StoreError(unexpected(&other).message)),
            Err(error) => return Err(StoreError(error.message)),
        };
        let events = page
            .events
            .into_iter()
            .filter_map(|event| {
                // The service only sends events it could read; anything
                // that does not parse is left out of the export.
                Some(Event {
                    id: EventId(event.id),
                    data: EventData {
                        file_path: event.file_path,
                        sha256: event.sha256.as_deref().and_then(Sha256::from_hex),
                        threat_name: event.threat_name,
                        actor: event.actor,
                        action: event.action,
                        details: event.details,
                        rule_author: event.rule_author,
                        rule_reference: event.rule_reference,
                        ..EventData::new(
                            Timestamp::parse(&event.occurred_at)?,
                            EventKind::parse(&event.kind)?,
                            Severity::parse(&event.severity)?,
                        )
                    },
                })
            })
            .collect();
        Ok(DomainPage {
            events,
            total: page.total,
        })
    }
}

fn domain_filter(filter: &HistoryFilter) -> Result<EventFilter, UiError> {
    let invalid = || UiError::new("failed", "filtro no válido");
    Ok(EventFilter {
        from: filter
            .from
            .as_deref()
            .map(|from| Timestamp::parse(from).ok_or_else(invalid))
            .transpose()?,
        until: None,
        kind: filter
            .kind
            .as_deref()
            .map(|kind| EventKind::parse(kind).ok_or_else(invalid))
            .transpose()?,
        severity: filter
            .severity
            .as_deref()
            .map(|severity| Severity::parse(severity).ok_or_else(invalid))
            .transpose()?,
    })
}

/// Where an export is written: the user's Downloads folder, with the time
/// in the name so nothing is overwritten.
fn export_path() -> PathBuf {
    let folder = std::env::var_os("USERPROFILE")
        .map(|profile| PathBuf::from(profile).join("Downloads"))
        .filter(|folder| folder.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let now = Timestamp::from_system_time(std::time::SystemTime::now())
        .to_string()
        .replace([':', '-'], "");
    folder.join(format!("oxideguard-historial-{now}.csv"))
}

/// Exports the whole filtered history to CSV (RF-12) and returns where.
#[tauri::command]
pub async fn export_events(filter: Option<HistoryFilter>) -> Result<String, UiError> {
    let filter = domain_filter(&filter.unwrap_or_default())?;
    tauri::async_runtime::spawn_blocking(move || {
        let history = PipeHistory {
            client: Mutex::new(connect()?),
        };
        let path = export_path();
        let file = std::fs::File::create_new(&path)
            .map_err(|error| UiError::new("failed", format!("{}: {error}", path.display())))?;
        let mut out = std::io::BufWriter::new(file);
        og_application::export_events_csv(&history, &filter, &mut out)
            .map_err(|error| UiError::new("failed", error.to_string()))?;
        Ok(path.display().to_string())
    })
    .await
    .map_err(|error| UiError::new("failed", error.to_string()))?
}

#[derive(Debug, Serialize)]
pub struct QuarantineItem {
    id: i64,
    original_path: String,
    sha256: String,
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
                sha256: item.sha256,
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

/// The view to open first: a click on a notification starts the window with
/// an `oxideguard:` link (HU-24). Anything else opens the dashboard.
#[tauri::command]
pub fn launch_view() -> &'static str {
    view_for(std::env::args().nth(1).as_deref())
}

fn view_for(argument: Option<&str>) -> &'static str {
    match argument {
        Some(link) if link.trim_end_matches('/') == "oxideguard:quarantine" => "quarantine",
        _ => "home",
    }
}

#[derive(Debug, Serialize)]
pub struct SettingsInfo {
    update_url: Option<String>,
}

/// HU-23: the settings as the service reads them, never as the window
/// last set them.
#[tauri::command]
pub async fn settings() -> Result<SettingsInfo, UiError> {
    match call(request::Body::GetSettings(GetSettings {})).await? {
        response::Body::Settings(settings) => Ok(SettingsInfo {
            update_url: settings.update_url,
        }),
        other => Err(unexpected(&other)),
    }
}

/// Sets the update address, or clears it with `None`, in the elevated
/// helper, which checks it before saving it.
#[tauri::command]
pub async fn set_update_url(url: Option<String>) -> Result<(), UiError> {
    let mut args = vec!["settings".to_owned(), "update-url".to_owned()];
    match url.filter(|url| !url.trim().is_empty()) {
        Some(url) => args.push(url.trim().to_owned()),
        None => args.push("--clear".to_owned()),
    }
    args.extend(["--data-dir".to_owned(), data_dir().display().to_string()]);
    elevated(args).await
}

/// Exit codes of `og-cli` the window tells apart.
const CLI_NOT_AUTHORIZED: u32 = 3;
const CLI_DESTINATION: u32 = 4;
const CLI_CORRUPT: u32 = 5;

/// What an elevated helper's exit code means for the user.
fn helper_result(code: u32) -> Result<(), UiError> {
    match code {
        0 => Ok(()),
        CLI_NOT_AUTHORIZED => Err(UiError::new(
            "not_authorized",
            "el servicio no aceptó el permiso de administrador",
        )),
        CLI_DESTINATION => Err(UiError::new(
            "destination",
            "el archivo ya existe en su ubicación original o su carpeta ya no existe",
        )),
        CLI_CORRUPT => Err(UiError::new(
            "corrupt",
            "el archivo del almacén está dañado y no puede recuperarse",
        )),
        code => Err(UiError::new(
            "failed",
            format!("la operación falló (código {code}); el motivo está en el historial"),
        )),
    }
}

/// HU-18: operations that change the protection run in the elevated
/// helper, `og-cli`, after Windows asks the user (UAC). The window itself
/// never runs elevated.
async fn elevated(args: Vec<String>) -> Result<(), UiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let helper = sibling("og-cli.exe", "OG_UI_CLI_PATH");

        match og_infra_windows::run_elevated(&helper, &args) {
            Ok(code) => helper_result(code),
            Err(error) if error.raw_os_error() == Some(og_infra_windows::ERROR_CANCELLED) => {
                Err(UiError::new("cancelled", "no se concedió el permiso"))
            }
            Err(error) => Err(UiError::new("failed", error.to_string())),
        }
    })
    .await
    .map_err(|error| UiError::new("failed", error.to_string()))?
}

/// `og-cli service <args> --pipe <pipe>`.
fn service_args(args: &[&str]) -> Vec<String> {
    let mut all = vec!["service".to_owned()];
    all.extend(args.iter().map(|arg| (*arg).to_owned()));
    all.extend(["--pipe".to_owned(), pipe_name()]);
    all
}

#[tauri::command]
pub async fn add_exclusion(
    kind: String,
    value: String,
    note: Option<String>,
) -> Result<(), UiError> {
    let mut args = vec!["exclusions", "add", kind.as_str(), value.as_str()];
    let note = note.filter(|note| !note.trim().is_empty());
    if let Some(note) = &note {
        args.extend(["--note", note.as_str()]);
    }
    elevated(service_args(&args)).await
}

#[tauri::command]
pub async fn remove_exclusion(id: i64) -> Result<(), UiError> {
    let id = id.to_string();
    elevated(service_args(&["exclusions", "remove", &id])).await
}

#[tauri::command]
pub async fn start_custom_scan(paths: Vec<String>) -> Result<(), UiError> {
    let mut args = vec!["scan", "custom"];
    args.extend(paths.iter().map(String::as_str));
    elevated(service_args(&args)).await
}

#[tauri::command]
pub async fn delete_quarantined(id: i64) -> Result<(), UiError> {
    let id = id.to_string();
    elevated(service_args(&["quarantine", "delete", &id])).await
}

/// HU-12: the elevated helper restores the file itself, so it is written
/// with the identity of the administrator who asked, not the service's.
#[tauri::command]
pub async fn restore_quarantined(
    id: i64,
    exclude_hash: bool,
    to: Option<String>,
) -> Result<(), UiError> {
    let mut args = vec![
        "quarantine".to_owned(),
        "restore".to_owned(),
        id.to_string(),
        "--data-dir".to_owned(),
        data_dir().display().to_string(),
    ];
    if exclude_hash {
        args.push("--exclude-hash".to_owned());
    }
    if let Some(to) = to.filter(|to| !to.trim().is_empty()) {
        args.extend(["--to".to_owned(), to]);
    }
    elevated(args).await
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

    /// CU-03 A2 and A3: the window asks for another place, or explains the
    /// copy is damaged, depending on the helper's exit code.
    #[test]
    fn helper_exit_codes_are_told_apart() {
        assert_eq!(helper_result(0), Ok(()));
        assert_eq!(helper_result(3).unwrap_err().kind, "not_authorized");
        assert_eq!(helper_result(4).unwrap_err().kind, "destination");
        assert_eq!(helper_result(5).unwrap_err().kind, "corrupt");
        assert_eq!(helper_result(2).unwrap_err().kind, "failed");
    }

    #[test]
    fn only_known_links_choose_the_first_view() {
        assert_eq!(view_for(Some("oxideguard:quarantine")), "quarantine");
        assert_eq!(view_for(Some("oxideguard:quarantine/")), "quarantine");
        assert_eq!(view_for(Some("oxideguard:home")), "home");
        assert_eq!(view_for(Some("oxideguard:../../etc")), "home");
        assert_eq!(view_for(None), "home");
    }

    #[test]
    fn history_filters_are_checked() {
        let valid = HistoryFilter {
            from: Some("2026-12-01T00:00:00Z".to_owned()),
            kind: Some("detection".to_owned()),
            severity: Some("high".to_owned()),
        };
        let filter = domain_filter(&valid).unwrap();
        assert_eq!(filter.kind, Some(EventKind::Detection));
        assert_eq!(filter.severity, Some(Severity::High));

        let invalid = HistoryFilter {
            kind: Some("virus".to_owned()),
            ..HistoryFilter::default()
        };
        assert!(domain_filter(&invalid).is_err());
    }

    #[test]
    fn exports_never_overwrite_and_end_in_csv() {
        let path = export_path();

        assert_eq!(path.extension().unwrap(), "csv");
        assert!(
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("oxideguard-historial-")
        );
    }
}
