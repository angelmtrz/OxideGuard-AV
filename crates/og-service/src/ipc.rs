//! Requests that arrive through the pipe (HU-17), and who may make them
//! (HU-18).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use og_application::{DeleteQuarantined, DeleteQuarantinedError, ManageExclusionsError};
use og_domain::{
    Event, EventData, EventFilter, EventId, EventKind, EventLog, ExclusionError, ExclusionId,
    ExclusionKind, QuarantineId, QuarantineItem, QuarantineStatus, QuarantineStore,
    SETTING_UPDATE_URL, SettingStore, Severity, SignatureVersionStore, StoredExclusion, Timestamp,
};
use og_infra_ipc::{ClientIdentity, RequestHandler};
use og_proto::{
    Done, ErrorCode, Events, Exclusions, Failure, PROTOCOL_VERSION, Quarantine, Request, Response,
    SignatureStatus, Status, request, response,
};

use crate::core::{Services, now};

/// Events returned per page when the client does not say.
const DEFAULT_PAGE: u32 = 50;
const MAX_PAGE: u32 = 500;

pub struct Handler {
    services: Arc<Services>,
    /// Treats every client as an elevated administrator. Only debug builds
    /// in console mode set it, so tests can run without elevation.
    trust_clients: bool,
}

impl Handler {
    pub fn new(services: Arc<Services>, trust_clients: bool) -> Self {
        Self {
            services,
            trust_clients: trust_clients && cfg!(debug_assertions),
        }
    }

    fn dispatch(&self, body: request::Body, client: &ClientIdentity) -> response::Body {
        let result = match body {
            request::Body::GetStatus(_) => self.status(),
            request::Body::ListEvents(list) => self.events(&list),
            request::Body::ListQuarantine(_) => self.quarantine(),
            request::Body::ListExclusions(_) => self.exclusions(),
            request::Body::AddExclusion(add) => self.add_exclusion(&add, client),
            request::Body::RemoveExclusion(remove) => self.remove_exclusion(remove.id, client),
            request::Body::DeleteQuarantined(delete) => self.delete_quarantined(delete.id, client),
            request::Body::CheckForUpdates(_) => Ok(response::Body::Update(
                crate::updates::check_now(&self.services),
            )),
            request::Body::StartScan(start) => self.start_scan(&start, client),
            request::Body::ControlScan(control) => self.control_scan(&control, client),
            request::Body::GetScanProgress(_) => crate::scans::progress(&self.services)
                .map(response::Body::Scan)
                .ok_or_else(|| failure(ErrorCode::NotFound, "no scan has run yet")),
            request::Body::GetSettings(_) => self
                .services
                .state
                .setting(SETTING_UPDATE_URL)
                .map(|update_url| response::Body::Settings(og_proto::Settings { update_url }))
                .map_err(internal),
        };
        result.unwrap_or_else(response::Body::Error)
    }

    fn status(&self) -> Result<response::Body, Failure> {
        let monitor = &self.services.monitor;
        let state = &self.services.state;
        let loaded = self
            .services
            .signatures
            .read()
            .map(|signatures| signatures.is_some())
            .unwrap_or(false);
        let at = now();
        let signatures = match state.active().map_err(internal)? {
            Some(version) if loaded => Some(SignatureStatus {
                version: version.version,
                published_at: version.published_at.to_string(),
                rules_count: version.rules_count,
                age_days: version.age_days(at),
                stale: version.is_stale(at),
            }),
            _ => None,
        };
        let last_scan = state
            .query(
                &EventFilter {
                    kind: Some(EventKind::Scan),
                    ..EventFilter::default()
                },
                None,
                1,
            )
            .map_err(internal)?
            .events
            .first()
            .map(|event| event.data.occurred_at.to_string());
        let quarantined = QuarantineStore::list(state.as_ref())
            .map_err(internal)?
            .iter()
            .filter(|item| item.status == QuarantineStatus::Quarantined)
            .count() as u64;

        Ok(response::Body::Status(Status {
            service_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol: PROTOCOL_VERSION,
            signatures,
            real_time_protection: false,
            last_scan_at: last_scan,
            quarantined_items: quarantined,
            scan: crate::scans::progress(&self.services),
            monitored_file_changes: monitor.file_changes.load(Ordering::Relaxed),
            monitored_process_starts: monitor.process_starts.load(Ordering::Relaxed),
        }))
    }

    fn events(&self, list: &og_proto::ListEvents) -> Result<response::Body, Failure> {
        let date = |text: &Option<String>| {
            text.as_deref()
                .map(|text| Timestamp::parse(text).ok_or_else(|| invalid("invalid date")))
                .transpose()
        };
        let filter = EventFilter {
            from: date(&list.from)?,
            until: date(&list.until)?,
            kind: list
                .kind
                .as_deref()
                .map(|kind| EventKind::parse(kind).ok_or_else(|| invalid("unknown event kind")))
                .transpose()?,
            severity: list
                .severity
                .as_deref()
                .map(|level| Severity::parse(level).ok_or_else(|| invalid("unknown severity")))
                .transpose()?,
        };
        let limit = match list.limit {
            0 => DEFAULT_PAGE,
            limit => limit.min(MAX_PAGE),
        };
        let page = self
            .services
            .state
            .query(&filter, list.before_id.map(EventId), limit)
            .map_err(internal)?;
        Ok(response::Body::Events(Events {
            events: page.events.iter().map(event).collect(),
            total: page.total,
        }))
    }

    fn quarantine(&self) -> Result<response::Body, Failure> {
        let items = QuarantineStore::list(self.services.state.as_ref()).map_err(internal)?;
        Ok(response::Body::Quarantine(Quarantine {
            items: items.iter().map(quarantine_item).collect(),
        }))
    }

    fn exclusions(&self) -> Result<response::Body, Failure> {
        let listing = self.services.exclusions.list().map_err(internal)?;
        Ok(response::Body::Exclusions(Exclusions {
            items: listing.exclusions.iter().map(exclusion).collect(),
            rejected: listing.rejected,
        }))
    }

    fn add_exclusion(
        &self,
        add: &og_proto::AddExclusion,
        client: &ClientIdentity,
    ) -> Result<response::Body, Failure> {
        let kind =
            ExclusionKind::parse(&add.kind).ok_or_else(|| invalid("unknown exclusion kind"))?;
        let stored = self
            .services
            .exclusions
            .add(kind, &add.value, add.note.as_deref(), &client.sid, now())
            .map_err(exclusion_failure)?;
        Ok(response::Body::Exclusion(exclusion(&stored)))
    }

    fn remove_exclusion(
        &self,
        id: i64,
        client: &ClientIdentity,
    ) -> Result<response::Body, Failure> {
        self.services
            .exclusions
            .remove(ExclusionId(id), &client.sid, now())
            .map_err(exclusion_failure)?;
        Ok(response::Body::Done(Done {}))
    }

    fn delete_quarantined(
        &self,
        id: i64,
        client: &ClientIdentity,
    ) -> Result<response::Body, Failure> {
        DeleteQuarantined::new(self.services.vault.clone(), self.services.state.clone())
            .execute(QuarantineId(id), Some(&client.sid), now())
            .map_err(|error| match error {
                DeleteQuarantinedError::NotFound => failure(ErrorCode::NotFound, "no such item"),
                DeleteQuarantinedError::NotInQuarantine(status) => failure(
                    ErrorCode::Rejected,
                    &format!("the item is not in quarantine: {}", status.as_str()),
                ),
                other => internal(other),
            })?;
        Ok(response::Body::Done(Done {}))
    }

    fn start_scan(
        &self,
        start: &og_proto::StartScan,
        client: &ClientIdentity,
    ) -> Result<response::Body, Failure> {
        use crate::scans::{StartError, custom_scan_roots, quick_scan_roots};

        let kind =
            og_domain::ScanKind::parse(&start.kind).ok_or_else(|| invalid("unknown scan kind"))?;
        if kind != og_domain::ScanKind::Custom && !start.paths.is_empty() {
            return Err(invalid("only a custom scan takes paths"));
        }
        let roots = match kind {
            og_domain::ScanKind::Quick => quick_scan_roots(&client.sid),
            og_domain::ScanKind::Full => og_infra_windows::fixed_drives(),
            og_domain::ScanKind::Custom => custom_scan_roots(&start.paths).map_err(|error| {
                let StartError::InvalidPaths(reason) = error else {
                    return internal("unexpected");
                };
                invalid(&reason)
            })?,
        };
        crate::scans::start(&self.services, kind, roots).map_err(|error| match error {
            StartError::AlreadyRunning => {
                failure(ErrorCode::Rejected, "a scan is already in progress")
            }
            StartError::NoSignatures => failure(
                ErrorCode::Rejected,
                "no signatures are loaded: nothing could be detected",
            ),
            StartError::InvalidPaths(reason) => invalid(&reason),
            StartError::Store(reason) => internal(reason),
        })?;
        crate::scans::progress(&self.services)
            .map(response::Body::Scan)
            .ok_or_else(|| internal("the scan started but has no progress"))
    }

    fn control_scan(
        &self,
        control: &og_proto::ControlScan,
        client: &ClientIdentity,
    ) -> Result<response::Body, Failure> {
        use crate::scans::Control;

        let action = match control.action.as_str() {
            "pause" => Control::Pause,
            "resume" => Control::Resume,
            "cancel" => Control::Cancel,
            _ => return Err(invalid("unknown scan action")),
        };
        if !crate::scans::control(&self.services, action) {
            return Err(failure(ErrorCode::NotFound, "no scan is in progress"));
        }
        // Who paused or cancelled a scan is worth knowing later.
        let event = EventData {
            actor: Some(client.sid.clone()),
            pid: Some(client.process_id),
            action: Some(format!("scan_{}_requested", control.action)),
            ..EventData::new(now(), EventKind::Scan, Severity::Info)
        };
        let _ = self.services.state.record(&event);
        crate::scans::progress(&self.services)
            .map(response::Body::Scan)
            .ok_or_else(|| internal("the scan has no progress"))
    }

    /// Records a refused request, so that attempts leave a trace (HU-18).
    fn record_denial(&self, operation: &str, client: &ClientIdentity) {
        let event = EventData {
            actor: Some(client.sid.clone()),
            action: Some("request_denied".to_owned()),
            details: Some(format!(
                "{operation} needs an elevated administrator; asked by process {}",
                client.process_id
            )),
            pid: Some(client.process_id),
            ..EventData::new(now(), EventKind::Config, Severity::Warning)
        };
        let _ = self.services.state.record(&event);
    }
}

impl RequestHandler for Handler {
    fn handle(&self, request: Request, client: &ClientIdentity) -> Response {
        let body = if request.protocol != PROTOCOL_VERSION {
            response::Body::Error(failure(
                ErrorCode::UnsupportedProtocol,
                &format!("this service speaks protocol {PROTOCOL_VERSION}"),
            ))
        } else {
            match request.body {
                None => response::Body::Error(invalid("empty request")),
                Some(body) => match sensitive_operation(&body) {
                    Some(operation) if !client.elevated_admin && !self.trust_clients => {
                        self.record_denial(operation, client);
                        response::Body::Error(failure(
                            ErrorCode::NotAuthorized,
                            "this operation needs an elevated administrator",
                        ))
                    }
                    _ => self.dispatch(body, client),
                },
            }
        };
        Response {
            id: request.id,
            body: Some(body),
        }
    }

    fn protocol_violation(&self, reason: &str, client: Option<&ClientIdentity>) {
        let event = EventData {
            actor: client.map(|client| client.sid.clone()),
            pid: client.map(|client| client.process_id),
            action: Some("protocol_violation".to_owned()),
            details: Some(reason.to_owned()),
            ..EventData::new(now(), EventKind::Error, Severity::Warning)
        };
        let _ = self.services.state.record(&event);
    }
}

/// The operations that change the protection, by name; `None` for queries
/// and for asking for new signatures, which are signed and only ever newer.
fn sensitive_operation(body: &request::Body) -> Option<&'static str> {
    match body {
        request::Body::AddExclusion(_) => Some("add_exclusion"),
        request::Body::RemoveExclusion(_) => Some("remove_exclusion"),
        request::Body::DeleteQuarantined(_) => Some("delete_quarantined"),
        // Reading any path as SYSTEM would let a user learn what files other
        // users have (AM-17). Quick and full scans cover fixed places.
        request::Body::StartScan(start) if start.kind == "custom" => Some("custom_scan"),
        request::Body::GetStatus(_)
        | request::Body::ListEvents(_)
        | request::Body::ListQuarantine(_)
        | request::Body::ListExclusions(_)
        | request::Body::CheckForUpdates(_)
        | request::Body::StartScan(_)
        | request::Body::ControlScan(_)
        | request::Body::GetScanProgress(_)
        | request::Body::GetSettings(_) => None,
    }
}

fn failure(code: ErrorCode, message: &str) -> Failure {
    Failure {
        code: code as i32,
        message: message.to_owned(),
    }
}

fn invalid(message: &str) -> Failure {
    failure(ErrorCode::InvalidRequest, message)
}

fn internal(error: impl std::fmt::Display) -> Failure {
    failure(ErrorCode::Internal, &error.to_string())
}

fn exclusion_failure(error: ManageExclusionsError) -> Failure {
    match error {
        ManageExclusionsError::Rejected(ExclusionError::Invalid(reason)) => {
            failure(ErrorCode::InvalidRequest, reason)
        }
        ManageExclusionsError::Rejected(ExclusionError::TooBroad(reason)) => {
            failure(ErrorCode::Rejected, &format!("too broad: {reason}"))
        }
        ManageExclusionsError::Duplicate(id) => failure(
            ErrorCode::Rejected,
            &format!("the same exclusion exists with id {}", id.0),
        ),
        ManageExclusionsError::NotFound => failure(ErrorCode::NotFound, "no such exclusion"),
        ManageExclusionsError::Store(error) => internal(error),
    }
}

fn event(event: &Event) -> og_proto::Event {
    let data = &event.data;
    og_proto::Event {
        id: event.id.0,
        occurred_at: data.occurred_at.to_string(),
        kind: data.kind.as_str().to_owned(),
        severity: data.severity.as_str().to_owned(),
        file_path: data.file_path.clone(),
        sha256: data.sha256.map(|hash| hash.to_string()),
        threat_name: data.threat_name.clone(),
        actor: data.actor.clone(),
        action: data.action.clone(),
        details: data.details.clone(),
        rule_author: data.rule_author.clone(),
        rule_reference: data.rule_reference.clone(),
    }
}

fn quarantine_item(item: &QuarantineItem) -> og_proto::QuarantineItem {
    og_proto::QuarantineItem {
        id: item.id.0,
        original_path: item.original_path.clone(),
        sha256: item.sha256.to_string(),
        file_size: item.file_size,
        threat_name: item.threat_name.clone(),
        status: item.status.as_str().to_owned(),
        quarantined_at: item.quarantined_at.to_string(),
        resolved_at: item.resolved_at.map(|at| at.to_string()),
    }
}

fn exclusion(stored: &StoredExclusion) -> og_proto::Exclusion {
    og_proto::Exclusion {
        id: stored.id.0,
        kind: stored.exclusion.kind().as_str().to_owned(),
        value: stored.exclusion.value().to_owned(),
        note: stored.note.clone(),
        created_by: stored.created_by.clone(),
        created_at: stored.created_at.to_string(),
    }
}
