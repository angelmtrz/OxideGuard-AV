use std::io;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread::JoinHandle;

use og_infra_windows::{ClientIdentity, PipeSecurity, client_identity, create_pipe};
use og_proto::{
    ErrorCode, Failure, FrameError, Request, Response, decode, encode_frame, frame_length, response,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{Semaphore, watch};

use crate::MAX_CONNECTIONS;

/// Decides what to do with each request.
pub trait RequestHandler: Send + Sync + 'static {
    /// Handles one request. It runs on a thread where blocking is allowed,
    /// such as for database access.
    fn handle(&self, request: Request, client: &ClientIdentity) -> Response;

    /// Called when a connection is dropped for breaking the protocol: an
    /// oversized or malformed message (AM-06). Useful to record it.
    fn protocol_violation(&self, _reason: &str, _client: Option<&ClientIdentity>) {}
}

/// The running server. Dropping it without [`PipeServer::stop`] leaves the
/// thread running until the process ends.
pub struct PipeServer {
    shutdown: watch::Sender<bool>,
    thread: Option<JoinHandle<()>>,
}

impl PipeServer {
    /// Creates the pipe and starts serving it.
    ///
    /// Fails if another process already has a pipe with this name: the
    /// first instance is created with the flag that makes the name exclusive,
    /// so the service is never second to an impostor.
    pub fn start(name: &str, handler: Arc<dyn RequestHandler>) -> io::Result<Self> {
        let (shutdown, shutdown_seen) = watch::channel(false);
        let (ready, started) = mpsc::channel();
        let name = name.to_owned();

        let thread = std::thread::Builder::new()
            .name("og-ipc".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready.send(Err(error));
                        return;
                    }
                };
                runtime.block_on(serve(name, handler, shutdown_seen, ready));
            })?;

        match started.recv() {
            Ok(Ok(())) => Ok(Self {
                shutdown,
                thread: Some(thread),
            }),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => Err(io::Error::other("the pipe server thread stopped")),
        }
    }

    /// Stops accepting clients, closes the open connections and waits for
    /// the thread to end.
    pub fn stop(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn options(first: bool) -> ServerOptions {
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true)
        .max_instances(MAX_CONNECTIONS + 1);
    options
}

async fn serve(
    name: String,
    handler: Arc<dyn RequestHandler>,
    mut shutdown: watch::Receiver<bool>,
    ready: mpsc::Sender<io::Result<()>>,
) {
    let security = match PipeSecurity::service() {
        Ok(security) => security,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    let mut listening = match create_pipe(&options(true), &name, &security) {
        Ok(pipe) => pipe,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    let _ = ready.send(Ok(()));

    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            connected = listening.connect() => {
                if connected.is_err() {
                    // The client left before being served; the instance is
                    // reused for the next one.
                    let _ = listening.disconnect();
                    continue;
                }
            }
        }

        // The next client waits until a slot is free.
        let slot = tokio::select! {
            _ = shutdown.changed() => break,
            slot = slots.clone().acquire_owned() => match slot {
                Ok(slot) => slot,
                Err(_) => break,
            },
        };
        let next = match create_pipe(&options(false), &name, &security) {
            Ok(next) => next,
            Err(_) => {
                // Without a new instance nobody else can connect; the
                // current client is still served.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let connection = std::mem::replace(&mut listening, next);
        let handler = handler.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            serve_connection(connection, handler, shutdown).await;
            drop(slot);
        });
    }
}

/// Serves one client until it leaves, breaks the protocol, or the server
/// stops.
async fn serve_connection(
    mut pipe: NamedPipeServer,
    handler: Arc<dyn RequestHandler>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut identity: Option<Arc<ClientIdentity>> = None;
    loop {
        let request = tokio::select! {
            _ = shutdown.changed() => break,
            request = read_request(&mut pipe) => request,
        };
        let request = match request {
            Ok(Some(request)) => request,
            Ok(None) => break,
            Err(FrameError::Io(_)) => break,
            Err(error) => {
                handler.protocol_violation(&error.to_string(), identity.as_deref());
                let _ = write_response(&mut pipe, &protocol_error(&error)).await;
                break;
            }
        };

        // Only possible once the client has written: the system requires a
        // read before the server may take the client's identity.
        let client = match &identity {
            Some(client) => client.clone(),
            None => match client_identity(&pipe) {
                Ok(client) => identity.insert(Arc::new(client)).clone(),
                Err(_) => break,
            },
        };

        let handler = handler.clone();
        let response =
            match tokio::task::spawn_blocking(move || handler.handle(request, &client)).await {
                Ok(response) => response,
                Err(_) => break,
            };
        if write_response(&mut pipe, &response).await.is_err() {
            break;
        }
    }
    // Dropping the instance closes it. Disconnecting instead would throw
    // away what the client has not read yet, such as a last error response.
    drop(pipe);
}

/// `None` when the client closed the connection between messages.
async fn read_request(pipe: &mut NamedPipeServer) -> Result<Option<Request>, FrameError> {
    let mut header = [0u8; 4];
    match pipe.read_exact(&mut header).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) if error.raw_os_error() == Some(ERROR_BROKEN_PIPE) => return Ok(None),
        Err(error) => return Err(FrameError::Io(error)),
    }
    // Checked before reserving memory for the body (AM-06).
    let mut body = vec![0u8; frame_length(header)?];
    pipe.read_exact(&mut body).await?;
    decode(&body).map(Some)
}

const ERROR_BROKEN_PIPE: i32 = 109;

async fn write_response(pipe: &mut NamedPipeServer, response: &Response) -> io::Result<()> {
    let frame = encode_frame(response).map_err(|error| io::Error::other(error.to_string()))?;
    pipe.write_all(&frame).await?;
    pipe.flush().await
}

fn protocol_error(error: &FrameError) -> Response {
    Response {
        id: 0,
        body: Some(response::Body::Error(Failure {
            code: ErrorCode::InvalidRequest as i32,
            message: error.to_string(),
        })),
    }
}
