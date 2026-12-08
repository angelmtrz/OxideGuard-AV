use og_domain::{
    Event, EventData, EventFilter, EventId, EventKind, EventLog, EventPage, Severity, Sha256,
    StoreError, Timestamp,
};
use rusqlite::types::Value;
use rusqlite::{Connection, Row, params, params_from_iter};

use crate::state::StateDb;

pub(crate) fn store_error(error: rusqlite::Error) -> StoreError {
    StoreError(error.to_string())
}

/// Inserts an event and returns its identifier. Used by every change that
/// must appear in the history, inside that change's transaction.
pub(crate) fn insert_event(connection: &Connection, event: &EventData) -> rusqlite::Result<i64> {
    connection.execute(
        "INSERT INTO event_log
         (occurred_at, kind, severity, file_path, sha256, threat_name, process_path, pid,
          user_sid, action_taken, details, rule_author, rule_reference)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            event.occurred_at.to_string(),
            event.kind.as_str(),
            event.severity.as_str(),
            event.file_path,
            event.sha256.as_ref().map(|hash| hash.as_bytes().as_slice()),
            event.threat_name,
            event.process_path,
            event.pid,
            event.actor,
            event.action,
            event.details,
            event.rule_author,
            event.rule_reference,
        ],
    )?;
    Ok(connection.last_insert_rowid())
}

/// Reads a stored timestamp. The text is checked like any other input: the
/// file may have been written by something else.
pub(crate) fn timestamp(text: &str) -> rusqlite::Result<Timestamp> {
    Timestamp::parse(text).ok_or_else(|| invalid(format!("invalid timestamp: {text}")))
}

pub(crate) fn invalid(message: String) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            message,
        )),
    )
}

/// Reads a stored hash, or `None` if it does not have the size of one.
pub(crate) fn sha256(bytes: Option<Vec<u8>>) -> Option<Sha256> {
    let bytes: [u8; 32] = bytes?.try_into().ok()?;
    Some(Sha256::from_bytes(bytes))
}

const COLUMNS: &str = "id, occurred_at, kind, severity, file_path, sha256, threat_name, \
                       process_path, pid, user_sid, action_taken, details, rule_author, \
                       rule_reference";

fn event(row: &Row<'_>) -> rusqlite::Result<Event> {
    let kind: String = row.get(2)?;
    let severity: String = row.get(3)?;
    let pid: Option<i64> = row.get(8)?;

    Ok(Event {
        id: EventId(row.get(0)?),
        data: EventData {
            occurred_at: timestamp(&row.get::<_, String>(1)?)?,
            kind: EventKind::parse(&kind)
                .ok_or_else(|| invalid(format!("invalid event kind: {kind}")))?,
            severity: Severity::parse(&severity)
                .ok_or_else(|| invalid(format!("invalid severity: {severity}")))?,
            file_path: row.get(4)?,
            sha256: sha256(row.get(5)?),
            threat_name: row.get(6)?,
            process_path: row.get(7)?,
            pid: pid.and_then(|pid| u32::try_from(pid).ok()),
            actor: row.get(9)?,
            action: row.get(10)?,
            details: row.get(11)?,
            rule_author: row.get(12)?,
            rule_reference: row.get(13)?,
        },
    })
}

/// Builds the WHERE clause for a filter. The values are always passed as
/// parameters, never written into the SQL text.
fn conditions(filter: &EventFilter) -> (String, Vec<Value>) {
    let mut clauses = Vec::new();
    let mut values = Vec::new();

    // Timestamps are stored as fixed-width text, which sorts like the time.
    if let Some(from) = filter.from {
        clauses.push("occurred_at >= ?");
        values.push(Value::Text(from.to_string()));
    }
    if let Some(until) = filter.until {
        clauses.push("occurred_at < ?");
        values.push(Value::Text(until.to_string()));
    }
    if let Some(kind) = filter.kind {
        clauses.push("kind = ?");
        values.push(Value::Text(kind.as_str().to_owned()));
    }
    if let Some(severity) = filter.severity {
        clauses.push("severity = ?");
        values.push(Value::Text(severity.as_str().to_owned()));
    }

    let sql = if clauses.is_empty() {
        "1".to_owned()
    } else {
        clauses.join(" AND ")
    };
    (sql, values)
}

impl EventLog for StateDb {
    fn record(&self, event: &EventData) -> Result<EventId, StoreError> {
        insert_event(&self.lock(), event)
            .map(EventId)
            .map_err(store_error)
    }

    fn query(
        &self,
        filter: &EventFilter,
        before: Option<EventId>,
        limit: u32,
    ) -> Result<EventPage, StoreError> {
        let (conditions, values) = conditions(filter);
        let connection = self.lock();

        let total: i64 = connection
            .query_row(
                &format!("SELECT COUNT(*) FROM event_log WHERE {conditions}"),
                params_from_iter(values.iter()),
                |row| row.get(0),
            )
            .map_err(store_error)?;

        let mut page_values = values;
        page_values.push(Value::Integer(before.map_or(i64::MAX, |id| id.0)));
        page_values.push(Value::Integer(i64::from(limit)));
        let mut statement = connection
            .prepare(&format!(
                "SELECT {COLUMNS} FROM event_log
                 WHERE {conditions} AND id < ? ORDER BY id DESC LIMIT ?"
            ))
            .map_err(store_error)?;
        let events = statement
            .query_map(params_from_iter(page_values.iter()), event)
            .map_err(store_error)?
            .collect::<rusqlite::Result<Vec<Event>>>()
            .map_err(store_error)?;

        Ok(EventPage {
            events,
            total: total.cast_unsigned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;

    fn open(dir: &TestDir) -> StateDb {
        StateDb::open(&dir.path().join("state.db")).unwrap()
    }

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).unwrap()
    }

    fn simple(when: &str, kind: EventKind, severity: Severity) -> EventData {
        EventData::new(at(when), kind, severity)
    }

    /// Five events over three days, of several kinds and severities.
    fn populated(dir: &TestDir) -> StateDb {
        let db = open(dir);
        let events = [
            ("2026-11-10T08:00:00Z", EventKind::Scan, Severity::Info),
            ("2026-11-10T09:00:00Z", EventKind::Detection, Severity::High),
            ("2026-11-11T10:00:00Z", EventKind::Config, Severity::Warning),
            ("2026-11-12T00:00:00Z", EventKind::Detection, Severity::High),
            ("2026-11-12T11:00:00Z", EventKind::Error, Severity::High),
        ];
        for (when, kind, severity) in events {
            db.record(&simple(when, kind, severity)).unwrap();
        }
        db
    }

    fn ids(page: &EventPage) -> Vec<i64> {
        page.events.iter().map(|event| event.id.0).collect()
    }

    #[test]
    fn an_event_is_read_back_with_every_field() {
        let dir = TestDir::new();
        let db = open(&dir);
        let data = EventData {
            file_path: Some(r"C:\Users\Ana\evil.exe".to_owned()),
            sha256: Some(Sha256::from_bytes([7; 32])),
            threat_name: Some("Test.Threat".to_owned()),
            process_path: Some(r"C:\Windows\explorer.exe".to_owned()),
            pid: Some(u32::MAX),
            actor: Some("S-1-5-18".to_owned()),
            action: Some("quarantined".to_owned()),
            details: Some("línea 1\nlínea 2".to_owned()),
            ..simple("2026-11-13T09:30:45Z", EventKind::Detection, Severity::High)
        };

        let id = db.record(&data).unwrap();
        let page = db.query(&EventFilter::default(), None, 10).unwrap();

        assert_eq!(page.total, 1);
        assert_eq!(page.events, [Event { id, data }]);
    }

    #[test]
    fn events_come_newest_first() {
        let dir = TestDir::new();
        let db = populated(&dir);

        let page = db.query(&EventFilter::default(), None, 10).unwrap();

        assert_eq!(ids(&page), [5, 4, 3, 2, 1]);
        assert_eq!(page.total, 5);
    }

    #[test]
    fn pages_follow_each_other_without_gaps_or_repeats() {
        let dir = TestDir::new();
        let db = populated(&dir);
        let filter = EventFilter::default();

        let first = db.query(&filter, None, 2).unwrap();
        // An event recorded between two pages does not shift the next one.
        db.record(&simple(
            "2026-11-13T00:00:00Z",
            EventKind::Scan,
            Severity::Info,
        ))
        .unwrap();
        let second = db
            .query(&filter, first.events.last().map(|e| e.id), 2)
            .unwrap();
        let third = db
            .query(&filter, second.events.last().map(|e| e.id), 2)
            .unwrap();
        let fourth = db
            .query(&filter, third.events.last().map(|e| e.id), 2)
            .unwrap();

        assert_eq!(ids(&first), [5, 4]);
        assert_eq!(ids(&second), [3, 2]);
        assert_eq!(ids(&third), [1]);
        assert!(fourth.events.is_empty());
        assert_eq!(first.total, 5);
        assert_eq!(second.total, 6);
    }

    #[test]
    fn the_date_filter_includes_the_start_and_excludes_the_end() {
        let dir = TestDir::new();
        let db = populated(&dir);
        let filter = EventFilter {
            from: Some(at("2026-11-10T09:00:00Z")),
            until: Some(at("2026-11-12")),
            ..EventFilter::default()
        };

        let page = db.query(&filter, None, 10).unwrap();

        assert_eq!(ids(&page), [3, 2]);
        assert_eq!(page.total, 2);
    }

    #[test]
    fn kind_and_severity_filters_combine() {
        let dir = TestDir::new();
        let db = populated(&dir);

        let detections = EventFilter {
            kind: Some(EventKind::Detection),
            ..EventFilter::default()
        };
        let high = EventFilter {
            severity: Some(Severity::High),
            ..EventFilter::default()
        };
        let high_errors = EventFilter {
            kind: Some(EventKind::Error),
            severity: Some(Severity::High),
            ..EventFilter::default()
        };
        let info_errors = EventFilter {
            kind: Some(EventKind::Error),
            severity: Some(Severity::Info),
            ..EventFilter::default()
        };

        assert_eq!(ids(&db.query(&detections, None, 10).unwrap()), [4, 2]);
        assert_eq!(ids(&db.query(&high, None, 10).unwrap()), [5, 4, 2]);
        assert_eq!(ids(&db.query(&high_errors, None, 10).unwrap()), [5]);
        assert_eq!(db.query(&info_errors, None, 10).unwrap().total, 0);
    }

    #[test]
    fn the_total_counts_all_pages_of_the_filter() {
        let dir = TestDir::new();
        let db = populated(&dir);
        let filter = EventFilter {
            severity: Some(Severity::High),
            ..EventFilter::default()
        };

        let page = db.query(&filter, None, 1).unwrap();

        assert_eq!(page.events.len(), 1);
        assert_eq!(page.total, 3);
    }

    #[test]
    fn events_survive_reopening() {
        let dir = TestDir::new();
        drop(populated(&dir));

        let page = open(&dir).query(&EventFilter::default(), None, 10).unwrap();

        assert_eq!(page.total, 5);
    }

    #[test]
    fn text_with_sql_in_it_is_stored_as_text() {
        let dir = TestDir::new();
        let db = open(&dir);
        let hostile = "x'); DROP TABLE event_log; --";
        let data = EventData {
            file_path: Some(hostile.to_owned()),
            ..simple("2026-11-13T00:00:00Z", EventKind::Detection, Severity::High)
        };

        db.record(&data).unwrap();
        let page = db.query(&EventFilter::default(), None, 10).unwrap();

        assert_eq!(page.events[0].data.file_path.as_deref(), Some(hostile));
    }
}
