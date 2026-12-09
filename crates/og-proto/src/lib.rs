//! Messages between the OxideGuard service and its clients (ADR-002).
//!
//! Each message is Protobuf, sent with a 4-byte little-endian length before
//! it. A client sends [`Request`]s and gets one [`Response`] for each, with
//! the same `id`. The messages are declared here directly with `prost`, so
//! this file is the schema: tags are never reused or renumbered, and a new
//! field or operation takes a new tag.
//!
//! Text fields that stand for a fixed set of values (event kinds, exclusion
//! kinds) carry the stable names of the domain, such as `detection`, and are
//! checked by the service like any other input.

use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};

/// Name of the service's pipe.
pub const PIPE_NAME: &str = r"\\.\pipe\OxideGuard.Service";

/// Version of this protocol. A request with another version is refused.
pub const PROTOCOL_VERSION: u32 = 1;

/// Largest message accepted, so that a client cannot exhaust the service's
/// memory (AM-06).
pub const MAX_FRAME_SIZE: usize = 1024 * 1024;

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Request {
    #[prost(uint32, tag = "1")]
    pub protocol: u32,
    /// Chosen by the client; the response carries it back.
    #[prost(uint64, tag = "2")]
    pub id: u64,
    #[prost(
        oneof = "request::Body",
        tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21"
    )]
    pub body: Option<request::Body>,
}

pub mod request {
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Body {
        #[prost(message, tag = "10")]
        GetStatus(super::GetStatus),
        #[prost(message, tag = "11")]
        ListEvents(super::ListEvents),
        #[prost(message, tag = "12")]
        ListQuarantine(super::ListQuarantine),
        #[prost(message, tag = "13")]
        ListExclusions(super::ListExclusions),
        #[prost(message, tag = "14")]
        AddExclusion(super::AddExclusion),
        #[prost(message, tag = "15")]
        RemoveExclusion(super::RemoveExclusion),
        #[prost(message, tag = "16")]
        DeleteQuarantined(super::DeleteQuarantined),
        #[prost(message, tag = "17")]
        CheckForUpdates(super::CheckForUpdates),
        #[prost(message, tag = "18")]
        StartScan(super::StartScan),
        #[prost(message, tag = "19")]
        ControlScan(super::ControlScan),
        #[prost(message, tag = "20")]
        GetScanProgress(super::GetScanProgress),
        #[prost(message, tag = "21")]
        GetSettings(super::GetSettings),
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetStatus {}

/// One page of the history, newest first.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListEvents {
    /// Events at this moment or later, `YYYY-MM-DDTHH:MM:SSZ`.
    #[prost(string, optional, tag = "1")]
    pub from: Option<String>,
    /// Events before this moment.
    #[prost(string, optional, tag = "2")]
    pub until: Option<String>,
    #[prost(string, optional, tag = "3")]
    pub kind: Option<String>,
    #[prost(string, optional, tag = "4")]
    pub severity: Option<String>,
    /// Identifier of the last event of the previous page.
    #[prost(int64, optional, tag = "5")]
    pub before_id: Option<i64>,
    #[prost(uint32, tag = "6")]
    pub limit: u32,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListQuarantine {}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListExclusions {}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AddExclusion {
    /// `path`, `extension`, `process` or `hash`.
    #[prost(string, tag = "1")]
    pub kind: String,
    #[prost(string, tag = "2")]
    pub value: String,
    #[prost(string, optional, tag = "3")]
    pub note: Option<String>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RemoveExclusion {
    #[prost(int64, tag = "1")]
    pub id: i64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DeleteQuarantined {
    #[prost(int64, tag = "1")]
    pub id: i64,
}

/// Asks the service to look for new signatures now (HU-15).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CheckForUpdates {}

/// Starts an on-demand scan (HU-19). Only one runs at a time.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StartScan {
    /// `quick`, `full` or `custom`.
    #[prost(string, tag = "1")]
    pub kind: String,
    /// Absolute paths, for a custom scan only.
    #[prost(string, repeated, tag = "2")]
    pub paths: Vec<String>,
}

/// Pauses, resumes or cancels the scan in progress.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ControlScan {
    /// `pause`, `resume` or `cancel`.
    #[prost(string, tag = "1")]
    pub action: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetScanProgress {}

/// The settings in effect, as the service reads them (HU-23).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetSettings {}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Settings {
    /// Where signature updates come from; absent when none is set and
    /// automatic updates are therefore off.
    #[prost(string, optional, tag = "1")]
    pub update_url: Option<String>,
}

/// Where a scan stands.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ScanProgress {
    #[prost(int64, tag = "1")]
    pub job_id: i64,
    /// `quick`, `full` or `custom`.
    #[prost(string, tag = "2")]
    pub kind: String,
    /// `running`, `paused`, `done`, `cancelled` or `failed`.
    #[prost(string, tag = "3")]
    pub status: String,
    #[prost(uint64, tag = "4")]
    pub files_scanned: u64,
    #[prost(uint64, tag = "5")]
    pub files_skipped: u64,
    #[prost(uint64, tag = "6")]
    pub threats_found: u64,
    /// Only known while the scan runs.
    #[prost(uint64, optional, tag = "7")]
    pub quarantined: Option<u64>,
    /// The file being scanned, while the scan runs.
    #[prost(string, optional, tag = "8")]
    pub current_path: Option<String>,
    #[prost(string, tag = "9")]
    pub started_at: String,
    #[prost(string, optional, tag = "10")]
    pub finished_at: Option<String>,
    #[prost(uint64, tag = "11")]
    pub elapsed_seconds: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Response {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(
        oneof = "response::Body",
        tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19"
    )]
    pub body: Option<response::Body>,
}

pub mod response {
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Body {
        #[prost(message, tag = "10")]
        Status(super::Status),
        #[prost(message, tag = "11")]
        Events(super::Events),
        #[prost(message, tag = "12")]
        Quarantine(super::Quarantine),
        #[prost(message, tag = "13")]
        Exclusions(super::Exclusions),
        #[prost(message, tag = "14")]
        Exclusion(super::Exclusion),
        #[prost(message, tag = "15")]
        Done(super::Done),
        #[prost(message, tag = "16")]
        Error(super::Failure),
        #[prost(message, tag = "17")]
        Update(super::UpdateResult),
        #[prost(message, tag = "18")]
        Scan(super::ScanProgress),
        #[prost(message, tag = "19")]
        Settings(super::Settings),
    }
}

/// What the dashboard shows (RF-09).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Status {
    #[prost(string, tag = "1")]
    pub service_version: String,
    #[prost(uint32, tag = "2")]
    pub protocol: u32,
    /// Absent when no signatures are installed or they could not be loaded.
    #[prost(message, optional, tag = "3")]
    pub signatures: Option<SignatureStatus>,
    /// False until the changes seen in real time are analysed (HU-31, HU-32).
    #[prost(bool, tag = "4")]
    pub real_time_protection: bool,
    #[prost(string, optional, tag = "5")]
    pub last_scan_at: Option<String>,
    #[prost(uint64, tag = "6")]
    pub quarantined_items: u64,
    /// The scan in progress, or the last one if none is running.
    #[prost(message, optional, tag = "7")]
    pub scan: Option<ScanProgress>,
    /// File changes seen by real-time watching since the service started,
    /// leaving out its own (HU-29).
    #[prost(uint64, tag = "8")]
    pub monitored_file_changes: u64,
    /// Process starts seen since the service started (HU-30).
    #[prost(uint64, tag = "9")]
    pub monitored_process_starts: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SignatureStatus {
    #[prost(uint64, tag = "1")]
    pub version: u64,
    #[prost(string, tag = "2")]
    pub published_at: String,
    #[prost(uint64, tag = "3")]
    pub rules_count: u64,
    #[prost(uint64, tag = "4")]
    pub age_days: u64,
    /// More than 7 days old (RF-09, HU-15).
    #[prost(bool, tag = "5")]
    pub stale: bool,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Event {
    #[prost(int64, tag = "1")]
    pub id: i64,
    #[prost(string, tag = "2")]
    pub occurred_at: String,
    #[prost(string, tag = "3")]
    pub kind: String,
    #[prost(string, tag = "4")]
    pub severity: String,
    #[prost(string, optional, tag = "5")]
    pub file_path: Option<String>,
    #[prost(string, optional, tag = "6")]
    pub sha256: Option<String>,
    #[prost(string, optional, tag = "7")]
    pub threat_name: Option<String>,
    #[prost(string, optional, tag = "8")]
    pub actor: Option<String>,
    #[prost(string, optional, tag = "9")]
    pub action: Option<String>,
    #[prost(string, optional, tag = "10")]
    pub details: Option<String>,
    #[prost(string, optional, tag = "11")]
    pub rule_author: Option<String>,
    #[prost(string, optional, tag = "12")]
    pub rule_reference: Option<String>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Events {
    #[prost(message, repeated, tag = "1")]
    pub events: Vec<Event>,
    #[prost(uint64, tag = "2")]
    pub total: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct QuarantineItem {
    #[prost(int64, tag = "1")]
    pub id: i64,
    #[prost(string, tag = "2")]
    pub original_path: String,
    #[prost(string, tag = "3")]
    pub sha256: String,
    #[prost(uint64, tag = "4")]
    pub file_size: u64,
    #[prost(string, tag = "5")]
    pub threat_name: String,
    /// `quarantined`, `restored`, `deleted` or `corrupt`.
    #[prost(string, tag = "6")]
    pub status: String,
    #[prost(string, tag = "7")]
    pub quarantined_at: String,
    #[prost(string, optional, tag = "8")]
    pub resolved_at: Option<String>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Quarantine {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<QuarantineItem>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Exclusion {
    #[prost(int64, tag = "1")]
    pub id: i64,
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(string, tag = "3")]
    pub value: String,
    #[prost(string, optional, tag = "4")]
    pub note: Option<String>,
    #[prost(string, tag = "5")]
    pub created_by: String,
    #[prost(string, tag = "6")]
    pub created_at: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Exclusions {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<Exclusion>,
    /// Stored rows that are not valid and were left out (AM-15).
    #[prost(uint32, tag = "2")]
    pub rejected: u32,
}

/// The operation was carried out and has nothing to return.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Done {}

/// The operation was not carried out.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Failure {
    #[prost(enumeration = "ErrorCode", tag = "1")]
    pub code: i32,
    /// For a person to read, in English.
    #[prost(string, tag = "2")]
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ErrorCode {
    Unspecified = 0,
    /// Malformed request, unknown operation or invalid value.
    InvalidRequest = 1,
    /// Another protocol version.
    UnsupportedProtocol = 2,
    /// The operation needs an elevated administrator (HU-18).
    NotAuthorized = 3,
    NotFound = 4,
    /// Valid, but refused by a rule: an exclusion too broad, a duplicate.
    Rejected = 5,
    Internal = 6,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct UpdateResult {
    #[prost(enumeration = "UpdateOutcome", tag = "1")]
    pub outcome: i32,
    /// The version in use after the check, if any.
    #[prost(uint64, optional, tag = "2")]
    pub version: Option<u64>,
    #[prost(string, optional, tag = "3")]
    pub message: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum UpdateOutcome {
    Unspecified = 0,
    UpToDate = 1,
    Installed = 2,
    /// No update address is configured.
    NotConfigured = 3,
    Failed = 4,
}

/// A message could not be sent or received.
#[derive(Debug)]
pub enum FrameError {
    /// The length announced is above [`MAX_FRAME_SIZE`].
    TooLarge(usize),
    /// The bytes are not a valid message.
    Malformed(prost::DecodeError),
    Io(io::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::TooLarge(size) => {
                write!(
                    f,
                    "message of {size} bytes, over the {MAX_FRAME_SIZE} byte limit"
                )
            }
            FrameError::Malformed(error) => write!(f, "malformed message: {error}"),
            FrameError::Io(error) => error.fmt(f),
        }
    }
}

impl Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> Self {
        FrameError::Io(error)
    }
}

/// The message with its length before it, ready to send.
pub fn encode_frame(message: &impl prost::Message) -> Result<Vec<u8>, FrameError> {
    let length = message.encoded_len();
    if length > MAX_FRAME_SIZE {
        return Err(FrameError::TooLarge(length));
    }
    let mut frame = Vec::with_capacity(4 + length);
    frame.extend_from_slice(&(length as u32).to_le_bytes());
    message
        .encode(&mut frame)
        .map_err(|error| FrameError::Io(io::Error::other(error)))?;
    Ok(frame)
}

/// Reads the length that starts a frame and checks it against the limit,
/// before any memory is reserved for the message.
pub fn frame_length(header: [u8; 4]) -> Result<usize, FrameError> {
    let length = u32::from_le_bytes(header) as usize;
    if length > MAX_FRAME_SIZE {
        return Err(FrameError::TooLarge(length));
    }
    Ok(length)
}

pub fn decode<T: prost::Message + Default>(bytes: &[u8]) -> Result<T, FrameError> {
    T::decode(bytes).map_err(FrameError::Malformed)
}

pub fn write_message(
    out: &mut impl Write,
    message: &impl prost::Message,
) -> Result<(), FrameError> {
    out.write_all(&encode_frame(message)?)?;
    out.flush()?;
    Ok(())
}

pub fn read_message<T: prost::Message + Default>(input: &mut impl Read) -> Result<T, FrameError> {
    let mut header = [0u8; 4];
    input.read_exact(&mut header)?;
    let mut body = vec![0u8; frame_length(header)?];
    input.read_exact(&mut body)?;
    decode(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(body: request::Body) -> Request {
        Request {
            protocol: PROTOCOL_VERSION,
            id: 7,
            body: Some(body),
        }
    }

    #[test]
    fn a_request_round_trips_through_a_frame() {
        let original = request(request::Body::AddExclusion(AddExclusion {
            kind: "path".to_owned(),
            value: r"C:\Proyectos\build".to_owned(),
            note: Some("compilación".to_owned()),
        }));
        let mut wire = Vec::new();

        write_message(&mut wire, &original).unwrap();
        let read: Request = read_message(&mut &wire[..]).unwrap();

        assert_eq!(read, original);
        assert_eq!(
            u32::from_le_bytes(wire[..4].try_into().unwrap()) as usize,
            wire.len() - 4
        );
    }

    #[test]
    fn a_response_with_an_error_round_trips() {
        let original = Response {
            id: 7,
            body: Some(response::Body::Error(Failure {
                code: ErrorCode::NotAuthorized as i32,
                message: "an elevated administrator is required".to_owned(),
            })),
        };
        let mut wire = Vec::new();

        write_message(&mut wire, &original).unwrap();
        let read: Response = read_message(&mut &wire[..]).unwrap();

        assert_eq!(read, original);
        let Some(response::Body::Error(failure)) = read.body else {
            panic!("an error was sent");
        };
        assert_eq!(failure.code(), ErrorCode::NotAuthorized);
    }

    /// AM-06: a length above the limit is refused before anything is read
    /// or reserved.
    #[test]
    fn an_announced_length_over_the_limit_is_refused() {
        let header = ((MAX_FRAME_SIZE + 1) as u32).to_le_bytes();

        assert!(matches!(frame_length(header), Err(FrameError::TooLarge(_))));
        assert_eq!(
            frame_length((MAX_FRAME_SIZE as u32).to_le_bytes()).unwrap(),
            MAX_FRAME_SIZE
        );

        let mut wire = u32::MAX.to_le_bytes().to_vec();
        wire.extend_from_slice(&[0; 16]);
        let result: Result<Request, _> = read_message(&mut &wire[..]);
        assert!(matches!(result, Err(FrameError::TooLarge(_))));
    }

    #[test]
    fn a_message_over_the_limit_is_not_sent() {
        let huge = request(request::Body::AddExclusion(AddExclusion {
            kind: "path".to_owned(),
            value: "x".repeat(MAX_FRAME_SIZE),
            note: None,
        }));

        assert!(matches!(encode_frame(&huge), Err(FrameError::TooLarge(_))));
    }

    #[test]
    fn garbage_is_a_malformed_message() {
        let mut wire = 3u32.to_le_bytes().to_vec();
        wire.extend_from_slice(&[0xff, 0xff, 0xff]);

        let result: Result<Request, _> = read_message(&mut &wire[..]);

        assert!(matches!(result, Err(FrameError::Malformed(_))));
    }

    #[test]
    fn a_truncated_frame_is_an_io_error() {
        let mut wire = encode_frame(&request(request::Body::GetStatus(GetStatus {}))).unwrap();
        wire.pop();

        let result: Result<Request, _> = read_message(&mut &wire[..]);

        assert!(matches!(result, Err(FrameError::Io(_))));
    }
}
