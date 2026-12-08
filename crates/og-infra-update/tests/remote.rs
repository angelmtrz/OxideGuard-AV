//! HU-15: downloads through the system's HTTP client, from a small server
//! on this machine.
#![cfg(windows)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Arc;

use og_domain::Sha256;
use og_infra_update::{FetchError, SourceUrl, UpdateIndex, download_package, fetch_index};

/// Serves fixed paths over HTTP/1.1 on a free local port, until dropped.
struct Server {
    port: u16,
}

impl Server {
    fn start(routes: HashMap<String, Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let routes = Arc::new(routes);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let routes = routes.clone();
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(&stream);
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).is_err() {
                        return;
                    }
                    // Skips the headers.
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty()
                    {
                        line.clear();
                    }
                    let path = request_line.split_whitespace().nth(1).unwrap_or("/");
                    let mut stream = &stream;
                    let (status, body) = match routes.get(path) {
                        Some(body) => ("200 OK", body.clone()),
                        None => ("404 Not Found", b"not found".to_vec()),
                    };
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(&body);
                });
            }
        });
        Self { port }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }
}

fn sha256(data: &[u8]) -> Sha256 {
    use sha2::Digest;
    Sha256::from_bytes(sha2::Sha256::digest(data).into())
}

fn serve(package: &[u8], announced: Sha256) -> Server {
    // The package address is only known once the port is, so the index is
    // served from a second server that points to the first.
    let packages = Server::start(HashMap::from([("/p.ogsig".to_owned(), package.to_vec())]));
    let index = format!(
        "oxideguard-update 1\nversion 2026120801\npackage {}\nsha256 {announced}\n",
        packages.url("/p.ogsig")
    );
    // The package server's thread keeps serving after its handle is gone.
    Server::start(HashMap::from([(
        "/latest.txt".to_owned(),
        index.into_bytes(),
    )]))
}

#[test]
fn the_index_and_its_package_are_downloaded() {
    let package = b"signed package bytes".repeat(10_000);
    let server = serve(&package, sha256(&package));

    let index = fetch_index(&SourceUrl::parse(&server.url("/latest.txt")).unwrap()).unwrap();
    let downloaded = download_package(&index).unwrap();

    assert_eq!(index.version, 2_026_120_801);
    assert_eq!(downloaded, package);
}

#[test]
fn a_package_that_is_not_the_announced_one_is_refused() {
    let server = serve(b"some other bytes", Sha256::from_bytes([1; 32]));
    let index: UpdateIndex =
        fetch_index(&SourceUrl::parse(&server.url("/latest.txt")).unwrap()).unwrap();

    assert_eq!(download_package(&index), Err(FetchError::Mismatch));
}

#[test]
fn a_missing_index_is_reported_with_its_status() {
    let server = Server::start(HashMap::new());

    let result = fetch_index(&SourceUrl::parse(&server.url("/latest.txt")).unwrap());

    assert_eq!(result, Err(FetchError::Status(404)));
}

#[test]
fn something_else_than_an_index_is_refused() {
    let server = Server::start(HashMap::from([(
        "/latest.txt".to_owned(),
        b"<html>captive portal</html>".to_vec(),
    )]));

    let result = fetch_index(&SourceUrl::parse(&server.url("/latest.txt")).unwrap());

    assert!(matches!(result, Err(FetchError::InvalidIndex(_))));
}

#[test]
fn an_unreachable_server_is_a_network_error() {
    // Nothing listens on this port once the listener is gone.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let result =
        fetch_index(&SourceUrl::parse(&format!("http://127.0.0.1:{port}/latest.txt")).unwrap());

    assert!(matches!(result, Err(FetchError::Network(_))));
}
