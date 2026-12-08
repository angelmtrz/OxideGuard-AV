//! HU-17: the real pipe, with the server and the client in this process.
#![cfg(windows)]

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use og_infra_ipc::{
    ClientError, ClientIdentity, PipeClient, PipeServer, RequestHandler, ServerCheck,
};
use og_proto::{GetStatus, MAX_FRAME_SIZE, Request, Response, Status, request, response};

static NEXT_PIPE: AtomicU32 = AtomicU32::new(0);

fn pipe_name() -> String {
    format!(
        r"\\.\pipe\og-ipc-test-{}-{}",
        std::process::id(),
        NEXT_PIPE.fetch_add(1, Ordering::SeqCst)
    )
}

/// Answers every request with the identity it saw, and counts protocol
/// violations.
#[derive(Default)]
struct Echo {
    violations: AtomicUsize,
    clients: Mutex<Vec<ClientIdentity>>,
}

impl RequestHandler for Echo {
    fn handle(&self, request: Request, client: &ClientIdentity) -> Response {
        self.clients.lock().unwrap().push(client.clone());
        Response {
            id: request.id,
            body: Some(response::Body::Status(Status {
                service_version: client.sid.clone(),
                protocol: request.protocol,
                real_time_protection: client.elevated_admin,
                quarantined_items: u64::from(client.process_id),
                ..Status::default()
            })),
        }
    }

    fn protocol_violation(&self, _reason: &str, _client: Option<&ClientIdentity>) {
        self.violations.fetch_add(1, Ordering::SeqCst);
    }
}

fn start() -> (String, Arc<Echo>, PipeServer) {
    let name = pipe_name();
    let handler = Arc::new(Echo::default());
    let server = PipeServer::start(&name, handler.clone()).unwrap();
    (name, handler, server)
}

/// The server runs in this test process, so this is its program.
fn this_program() -> ServerCheck {
    ServerCheck::Image(std::env::current_exe().unwrap())
}

fn status(client: &mut PipeClient) -> Status {
    match client.call(request::Body::GetStatus(GetStatus {})).unwrap() {
        response::Body::Status(status) => status,
        other => panic!("unexpected response {other:?}"),
    }
}

/// The SID of the user running the tests, read with a system tool.
fn current_sid() -> String {
    let output = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    text.trim()
        .rsplit(',')
        .next()
        .unwrap()
        .trim_matches('"')
        .to_owned()
}

#[test]
fn the_server_sees_who_the_client_is() {
    let (name, _handler, server) = start();
    let mut client = PipeClient::connect(&name, &this_program()).unwrap();

    let status = status(&mut client);

    assert_eq!(status.service_version, current_sid());
    assert_eq!(status.real_time_protection, og_infra_windows::is_elevated());
    assert_eq!(status.quarantined_items, u64::from(std::process::id()));
    assert_eq!(status.protocol, og_proto::PROTOCOL_VERSION);
    server.stop();
}

#[test]
fn several_requests_share_one_connection_and_one_identity() {
    let (name, handler, server) = start();
    let mut client = PipeClient::connect(&name, &this_program()).unwrap();

    for _ in 0..5 {
        status(&mut client);
    }

    let clients = handler.clients.lock().unwrap();
    assert_eq!(clients.len(), 5);
    assert!(clients.iter().all(|client| *client == clients[0]));
    drop(clients);
    server.stop();
}

#[test]
fn many_clients_are_served_at_once() {
    let (name, handler, server) = start();

    let threads: Vec<_> = (0..20)
        .map(|_| {
            let name = name.clone();
            std::thread::spawn(move || {
                let mut client = PipeClient::connect(&name, &ServerCheck::Any).unwrap();
                status(&mut client);
                status(&mut client);
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }

    assert_eq!(handler.clients.lock().unwrap().len(), 40);
    server.stop();
}

/// AM-06: a client announcing a message over 1 MB is cut off, and the
/// server goes on serving the others.
#[test]
fn an_oversized_frame_closes_only_that_connection() {
    let (name, handler, server) = start();
    let mut bad = PipeClient::connect(&name, &ServerCheck::Any).unwrap();

    bad.raw()
        .write_all(&((MAX_FRAME_SIZE + 1) as u32).to_le_bytes())
        .unwrap();
    let mut rest = Vec::new();
    let _ = bad.raw().read_to_end(&mut rest);

    let mut good = PipeClient::connect(&name, &ServerCheck::Any).unwrap();
    status(&mut good);
    assert_eq!(handler.violations.load(Ordering::SeqCst), 1);
    assert!(handler.clients.lock().unwrap().len() == 1);
    server.stop();
}

#[test]
fn garbage_gets_an_error_and_the_connection_is_closed() {
    let (name, handler, server) = start();
    let mut client = PipeClient::connect(&name, &ServerCheck::Any).unwrap();

    client
        .raw()
        .write_all(&[3, 0, 0, 0, 0xff, 0xff, 0xff])
        .unwrap();
    let response: Response = og_proto::read_message(client.raw()).unwrap();

    assert!(matches!(response.body, Some(response::Body::Error(_))));
    assert_eq!(handler.violations.load(Ordering::SeqCst), 1);
    assert!(client.call(request::Body::GetStatus(GetStatus {})).is_err());
    server.stop();
}

/// The first instance claims the name: a second server, such as an
/// impostor started before the service, cannot share it.
#[test]
fn a_second_server_cannot_take_the_same_name() {
    let (name, _handler, server) = start();

    let second = PipeServer::start(&name, Arc::new(Echo::default()));

    assert!(second.is_err());
    server.stop();
}

/// HU-20: the client does not trust a pipe served by another program.
#[test]
fn a_client_refuses_a_server_that_is_not_the_expected_program() {
    let (name, handler, server) = start();
    let expected = PathBuf::from(r"C:\Program Files\OxideGuard\og-service.exe");

    let result = PipeClient::connect(&name, &ServerCheck::Image(expected));

    let Err(ClientError::WrongServer(actual)) = result else {
        panic!("the wrong server was accepted");
    };
    assert_eq!(
        actual.file_name(),
        std::env::current_exe().unwrap().file_name()
    );
    assert!(handler.clients.lock().unwrap().is_empty());
    server.stop();
}

#[test]
fn without_a_server_the_client_says_so() {
    let result = PipeClient::connect(&pipe_name(), &ServerCheck::Any);

    assert!(matches!(result, Err(ClientError::NotRunning)));
}

#[test]
fn a_stopped_server_accepts_no_one() {
    let (name, _handler, server) = start();
    let mut connected = PipeClient::connect(&name, &ServerCheck::Any).unwrap();
    status(&mut connected);

    server.stop();

    assert!(matches!(
        PipeClient::connect(&name, &ServerCheck::Any),
        Err(ClientError::NotRunning)
    ));
    assert!(
        connected
            .call(request::Body::GetStatus(GetStatus {}))
            .is_err()
    );
}
