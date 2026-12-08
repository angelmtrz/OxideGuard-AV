//! Named Pipe between the service and its clients (HU-17, ADR-002).
//!
//! The server runs on its own thread with a small `tokio` runtime. Each
//! connection identifies its client once, after the first message, and hands
//! every request to a [`RequestHandler`] with that identity: the handler
//! decides what the client may do (HU-18).
//!
//! The client is synchronous: the command line and the interface's backend
//! send one request at a time.

mod client;
#[cfg(windows)]
mod server;

pub use client::{ClientError, PipeClient, ServerCheck};
pub use og_infra_windows::ClientIdentity;
#[cfg(windows)]
pub use server::{PipeServer, RequestHandler};

/// Most clients connected at the same time.
pub const MAX_CONNECTIONS: usize = 8;
