use std::error::Error;
use std::fmt;
use std::io::{self, Write};

use og_domain::{Event, EventFilter, EventLog, StoreError};

/// Events read from the history per query while exporting.
const PAGE_SIZE: u32 = 500;

const HEADER: &str = "id,occurred_at,kind,severity,file_path,sha256,threat_name,process_path,\
                      pid,actor,action,details,rule_author,rule_reference";

/// Why the export stopped. The output may hold part of the events.
#[derive(Debug)]
pub enum ExportError {
    Store(StoreError),
    Write(io::Error),
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExportError::Store(error) => error.fmt(f),
            ExportError::Write(error) => write!(f, "could not write the export: {error}"),
        }
    }
}

impl Error for ExportError {}

impl From<io::Error> for ExportError {
    fn from(error: io::Error) -> Self {
        ExportError::Write(error)
    }
}

/// Use case: write the events that match a filter as CSV, newest first
/// (RF-12). Returns how many events were written.
///
/// The output is UTF-8 with a byte order mark and CRLF line ends, which is
/// what spreadsheet programs open correctly.
pub fn export_events_csv(
    log: &dyn EventLog,
    filter: &EventFilter,
    out: &mut dyn Write,
) -> Result<u64, ExportError> {
    out.write_all("\u{feff}".as_bytes())?;
    out.write_all(HEADER.as_bytes())?;
    out.write_all(b"\r\n")?;

    let mut written = 0u64;
    let mut before = None;
    loop {
        let page = log
            .query(filter, before, PAGE_SIZE)
            .map_err(ExportError::Store)?;
        let Some(last) = page.events.last() else {
            break;
        };
        before = Some(last.id);

        for event in &page.events {
            out.write_all(row(event).as_bytes())?;
            written += 1;
        }
    }
    out.flush()?;
    Ok(written)
}

fn row(event: &Event) -> String {
    let data = &event.data;
    let fields = [
        event.id.0.to_string(),
        data.occurred_at.to_string(),
        data.kind.as_str().to_owned(),
        data.severity.as_str().to_owned(),
        text(&data.file_path),
        data.sha256.map(|hash| hash.to_string()).unwrap_or_default(),
        text(&data.threat_name),
        text(&data.process_path),
        data.pid.map(|pid| pid.to_string()).unwrap_or_default(),
        text(&data.actor),
        text(&data.action),
        text(&data.details),
        text(&data.rule_author),
        text(&data.rule_reference),
    ];
    let mut line = fields.join(",");
    line.push_str("\r\n");
    line
}

/// Formats a text that comes from outside (a file name, a rule name) as one
/// CSV field.
fn text(value: &Option<String>) -> String {
    let Some(value) = value else {
        return String::new();
    };

    // A spreadsheet runs a cell that starts with one of these as a formula.
    // A file name is chosen by whoever creates the file, so an event could
    // otherwise carry a formula into the spreadsheet of an administrator.
    let is_formula = value.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let needs_quotes = is_formula || value.contains([',', '"', '\r', '\n']);
    if !needs_quotes {
        return value.clone();
    }

    let mut field = String::with_capacity(value.len() + 3);
    field.push('"');
    if is_formula {
        field.push('\'');
    }
    field.push_str(&value.replace('"', "\"\""));
    field.push('"');
    field
}

#[cfg(test)]
mod tests {
    use super::*;
    use og_domain::{EventData, EventId, EventKind, EventPage, Severity, Sha256, Timestamp};
    use std::sync::Mutex;

    /// History kept in memory. It applies only the paging, and remembers the
    /// filters it was asked for.
    #[derive(Default)]
    struct FakeLog {
        events: Vec<Event>,
        filters: Mutex<Vec<EventFilter>>,
        failing: bool,
    }

    impl EventLog for FakeLog {
        fn record(&self, _event: &EventData) -> Result<EventId, StoreError> {
            unimplemented!("the export only reads")
        }

        fn query(
            &self,
            filter: &EventFilter,
            before: Option<EventId>,
            limit: u32,
        ) -> Result<EventPage, StoreError> {
            if self.failing {
                return Err(StoreError("broken".to_owned()));
            }
            self.filters.lock().unwrap().push(filter.clone());
            let events = self
                .events
                .iter()
                .rev()
                .filter(|event| before.is_none_or(|before| event.id < before))
                .take(limit as usize)
                .cloned()
                .collect();
            Ok(EventPage {
                events,
                total: self.events.len() as u64,
            })
        }
    }

    fn event(id: i64, data: EventData) -> Event {
        Event {
            id: EventId(id),
            data,
        }
    }

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_unix_seconds(seconds)
    }

    fn export(log: &FakeLog) -> (u64, String) {
        let mut out = Vec::new();
        let written = export_events_csv(log, &EventFilter::default(), &mut out).unwrap();
        (written, String::from_utf8(out).unwrap())
    }

    #[test]
    fn an_empty_history_exports_only_the_header() {
        let (written, csv) = export(&FakeLog::default());

        assert_eq!(written, 0);
        assert_eq!(csv, format!("\u{feff}{HEADER}\r\n"));
    }

    #[test]
    fn every_field_is_written_newest_first() {
        let detection = EventData {
            file_path: Some(r"C:\Users\Ana\evil.exe".to_owned()),
            sha256: Some(Sha256::from_bytes([0xab; 32])),
            threat_name: Some("Test.Threat".to_owned()),
            process_path: Some(r"C:\Windows\explorer.exe".to_owned()),
            pid: Some(4321),
            actor: Some("S-1-5-18".to_owned()),
            action: Some("quarantined".to_owned()),
            details: Some("rule Test_Threat".to_owned()),
            rule_author: Some("Ana Analyst".to_owned()),
            rule_reference: Some("https://example.com/a.yar".to_owned()),
            ..EventData::new(at(0), EventKind::Detection, Severity::High)
        };
        let log = FakeLog {
            events: vec![
                event(1, EventData::new(at(-1), EventKind::Scan, Severity::Info)),
                event(2, detection),
            ],
            ..FakeLog::default()
        };

        let (written, csv) = export(&log);

        assert_eq!(written, 2);
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(
            lines[1],
            format!(
                "2,1970-01-01T00:00:00Z,detection,high,C:\\Users\\Ana\\evil.exe,{},Test.Threat,\
                 C:\\Windows\\explorer.exe,4321,S-1-5-18,quarantined,rule Test_Threat,\
                 Ana Analyst,https://example.com/a.yar",
                "ab".repeat(32)
            )
        );
        assert_eq!(lines[2], "1,1969-12-31T23:59:59Z,scan,info,,,,,,,,,,");
        assert_eq!(lines[3], "");
        assert_eq!(lines.len(), 4);
    }

    #[test]
    fn separators_quotes_and_line_breaks_are_quoted() {
        let data = EventData {
            file_path: Some(r"C:\a,b\c.txt".to_owned()),
            threat_name: Some("say \"hi\"".to_owned()),
            details: Some("line one\nline two".to_owned()),
            ..EventData::new(at(0), EventKind::Error, Severity::Warning)
        };
        let log = FakeLog {
            events: vec![event(1, data)],
            ..FakeLog::default()
        };

        let (_, csv) = export(&log);

        assert!(csv.contains(r#","C:\a,b\c.txt","#), "{csv}");
        assert!(csv.contains(r#","say ""hi""","#), "{csv}");
        assert!(csv.ends_with("\"line one\nline two\",,\r\n"), "{csv}");
    }

    #[test]
    fn a_text_that_a_spreadsheet_would_run_is_neutralized() {
        for dangerous in ["=cmd|' /C calc'!A0", "+1+1", "-2+3", "@SUM(A1)", "\t=1"] {
            let data = EventData {
                threat_name: Some(dangerous.to_owned()),
                ..EventData::new(at(0), EventKind::Detection, Severity::High)
            };
            let log = FakeLog {
                events: vec![event(1, data)],
                ..FakeLog::default()
            };

            let (_, csv) = export(&log);

            assert!(csv.contains(&format!(",\"'{dangerous}\",")), "{csv}");
        }
    }

    #[test]
    fn all_pages_are_exported_without_repeating_events() {
        let count = i64::from(PAGE_SIZE) * 2 + 7;
        let log = FakeLog {
            events: (1..=count)
                .map(|id| event(id, EventData::new(at(id), EventKind::Scan, Severity::Info)))
                .collect(),
            ..FakeLog::default()
        };

        let (written, csv) = export(&log);

        assert_eq!(written, count as u64);
        let ids: Vec<i64> = csv
            .lines()
            .skip(1)
            .map(|line| line.split(',').next().unwrap().parse().unwrap())
            .collect();
        let expected: Vec<i64> = (1..=count).rev().collect();
        assert_eq!(ids, expected);
    }

    #[test]
    fn the_filter_is_passed_to_the_history() {
        let filter = EventFilter {
            from: Some(at(100)),
            until: Some(at(200)),
            kind: Some(EventKind::Detection),
            severity: Some(Severity::High),
        };
        let log = FakeLog::default();

        export_events_csv(&log, &filter, &mut Vec::new()).unwrap();

        assert_eq!(*log.filters.lock().unwrap(), [filter]);
    }

    #[test]
    fn a_history_failure_stops_the_export() {
        let log = FakeLog {
            failing: true,
            ..FakeLog::default()
        };

        let result = export_events_csv(&log, &EventFilter::default(), &mut Vec::new());

        assert!(matches!(result, Err(ExportError::Store(_))));
    }
}
