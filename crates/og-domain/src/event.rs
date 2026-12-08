use std::error::Error;
use std::fmt;

use crate::hash::Sha256;
use crate::time::Timestamp;

/// The durable store could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "storage error: {}", self.0)
    }
}

impl Error for StoreError {}

/// What an event is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    /// A threat was found, or something was done with one found earlier.
    Detection,
    Scan,
    Update,
    /// A change to the configuration, such as an exclusion.
    Config,
    License,
    Error,
}

impl EventKind {
    pub const ALL: [EventKind; 6] = [
        EventKind::Detection,
        EventKind::Scan,
        EventKind::Update,
        EventKind::Config,
        EventKind::License,
        EventKind::Error,
    ];

    /// Stable name, used for storage and export.
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Detection => "detection",
            EventKind::Scan => "scan",
            EventKind::Update => "update",
            EventKind::Config => "config",
            EventKind::License => "license",
            EventKind::Error => "error",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// How much attention an event deserves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Warning,
    High,
}

impl Severity {
    pub const ALL: [Severity; 3] = [Severity::Info, Severity::Warning, Severity::High];

    /// Stable name, used for storage and export.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::High => "high",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|severity| severity.as_str() == name)
    }
}

/// Identifier of a stored event. Later events have greater identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventId(pub i64);

/// What happened. Everything but the first three fields depends on the kind
/// of event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventData {
    pub occurred_at: Timestamp,
    pub kind: EventKind,
    pub severity: Severity,
    pub file_path: Option<String>,
    pub sha256: Option<Sha256>,
    pub threat_name: Option<String>,
    /// Program that touched the file, when real-time protection knows it.
    pub process_path: Option<String>,
    pub pid: Option<u32>,
    /// Who caused the event: the SID of the user when it is known.
    pub actor: Option<String>,
    /// Short stable word for what was done, such as `quarantined`.
    pub action: Option<String>,
    /// Free text for a person to read.
    pub details: Option<String>,
    /// Author of the rule that detected the threat (HU-57).
    pub rule_author: Option<String>,
    /// Link to the source of that rule.
    pub rule_reference: Option<String>,
}

impl EventData {
    /// An event with only the mandatory fields.
    pub fn new(occurred_at: Timestamp, kind: EventKind, severity: Severity) -> Self {
        Self {
            occurred_at,
            kind,
            severity,
            file_path: None,
            sha256: None,
            threat_name: None,
            process_path: None,
            pid: None,
            actor: None,
            action: None,
            details: None,
            rule_author: None,
            rule_reference: None,
        }
    }
}

/// A stored event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub id: EventId,
    pub data: EventData,
}

/// Which events to return. An empty filter matches all of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventFilter {
    /// Events at this moment or later.
    pub from: Option<Timestamp>,
    /// Events before this moment.
    pub until: Option<Timestamp>,
    pub kind: Option<EventKind>,
    pub severity: Option<Severity>,
}

/// One page of events, newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventPage {
    pub events: Vec<Event>,
    /// Number of events that match the filter, in all pages.
    pub total: u64,
}

/// Port for the history of events (RF-12).
pub trait EventLog: Send + Sync {
    fn record(&self, event: &EventData) -> Result<EventId, StoreError>;

    /// Returns up to `limit` events that match the filter, newest first.
    ///
    /// `before` is the identifier of the last event of the previous page, or
    /// `None` for the first page. Paging by identifier rather than by position
    /// keeps the pages stable while new events are being recorded.
    fn query(
        &self,
        filter: &EventFilter,
        before: Option<EventId>,
        limit: u32,
    ) -> Result<EventPage, StoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for kind in EventKind::ALL {
            assert_eq!(EventKind::parse(kind.as_str()), Some(kind));
        }
        for severity in Severity::ALL {
            assert_eq!(Severity::parse(severity.as_str()), Some(severity));
        }
        assert_eq!(EventKind::parse("Detection"), None);
        assert_eq!(Severity::parse("critical"), None);
    }

    #[test]
    fn severities_are_ordered() {
        assert!(Severity::Info < Severity::Warning);
        assert!(Severity::Warning < Severity::High);
    }
}
