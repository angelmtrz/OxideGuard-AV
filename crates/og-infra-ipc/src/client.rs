use std::error::Error;
use std::fmt;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use og_proto::{
    FrameError, PROTOCOL_VERSION, Request, Response, read_message, request, response, write_message,
};

/// What the client checks about the process at the other end of the pipe
/// before trusting it (HU-20: another process may have taken the pipe's
/// name first).
#[derive(Debug, Clone)]
pub enum ServerCheck {
    /// The server must be this program.
    Image(PathBuf),
    /// No check. Only for tests that run the server in their own process.
    Any,
}

#[derive(Debug)]
pub enum ClientError {
    /// No server is listening on the pipe.
    NotRunning,
    /// The pipe belongs to another program, which is not trusted.
    WrongServer(PathBuf),
    /// The server answered something that does not fit the protocol.
    Protocol(&'static str),
    Frame(FrameError),
    Io(io::Error),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::NotRunning => f.write_str("the OxideGuard service is not running"),
            ClientError::WrongServer(path) => write!(
                f,
                "the pipe is served by {}, not by the OxideGuard service",
                path.display()
            ),
            ClientError::Protocol(reason) => write!(f, "unexpected answer: {reason}"),
            ClientError::Frame(error) => error.fmt(f),
            ClientError::Io(error) => error.fmt(f),
        }
    }
}

impl Error for ClientError {}

impl From<FrameError> for ClientError {
    fn from(error: FrameError) -> Self {
        ClientError::Frame(error)
    }
}

/// A connection to the service.
pub struct PipeClient {
    pipe: File,
    next_id: u64,
}

const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PIPE_BUSY: i32 = 231;
/// How long to wait while every instance of the pipe is in use.
const BUSY_WAIT: Duration = Duration::from_secs(5);

impl PipeClient {
    pub fn connect(name: &str, check: &ServerCheck) -> Result<Self, ClientError> {
        let started = Instant::now();
        let pipe = loop {
            match open(name) {
                Ok(pipe) => break pipe,
                Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => {
                    return Err(ClientError::NotRunning);
                }
                Err(error)
                    if error.raw_os_error() == Some(ERROR_PIPE_BUSY)
                        && started.elapsed() < BUSY_WAIT =>
                {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => return Err(ClientError::Io(error)),
            }
        };

        if let ServerCheck::Image(expected) = check {
            let actual = og_infra_windows::server_image(&pipe).map_err(ClientError::Io)?;
            if !same_file(&actual, expected) {
                return Err(ClientError::WrongServer(actual));
            }
        }
        Ok(Self { pipe, next_id: 1 })
    }

    /// Sends one request and waits for its response.
    pub fn call(&mut self, body: request::Body) -> Result<response::Body, ClientError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = Request {
            protocol: PROTOCOL_VERSION,
            id,
            body: Some(body),
        };
        write_message(&mut self.pipe, &request)?;
        let response: Response = read_message(&mut self.pipe)?;
        if response.id != id {
            return Err(ClientError::Protocol("the response is for another request"));
        }
        response
            .body
            .ok_or(ClientError::Protocol("the response is empty"))
    }

    /// The pipe, for tests that need to write raw bytes.
    #[doc(hidden)]
    pub fn raw(&mut self) -> &mut File {
        &mut self.pipe
    }
}

/// Opens the pipe allowing the server only to identify the client, not to
/// act as it.
#[cfg(windows)]
fn open(name: &str) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;

    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    File::options()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(name)
}

#[cfg(not(windows))]
fn open(_name: &str) -> io::Result<File> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// Windows paths do not distinguish case, and the system may report a
/// `\\?\` prefix or another spelling of the same file.
fn same_file(a: &Path, b: &Path) -> bool {
    let normalize = |path: &Path| {
        std::fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_owned())
            .to_string_lossy()
            .to_lowercase()
    };
    normalize(a) == normalize(b)
}
