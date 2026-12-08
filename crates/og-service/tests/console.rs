//! Runs the real `og-service` binary in console mode. Installing it as a
//! Windows service needs administrator rights, so that part is not covered
//! here.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A temporary folder, deleted when dropped.
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("og-service-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        Self(path)
    }

    /// A pipe name of its own, so tests running at once do not collide.
    fn pipe(&self) -> String {
        let name = self.0.file_name().unwrap().to_string_lossy();
        format!(r"\\.\pipe\{name}")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Run {
    code: i32,
    ready_after: Option<Duration>,
    stderr: String,
}

/// Starts the service in console mode, waits until it reports that it is
/// ready, and stops it.
fn run_console(data_dir: &TestDir) -> Run {
    let started = Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_og-service"))
        .arg("console")
        .arg("--data-dir")
        .arg(&data_dir.0)
        .arg("--pipe")
        .arg(data_dir.pipe())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut first_line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut first_line)
        .unwrap();
    let ready_after = first_line
        .starts_with("Servicio listo")
        .then(|| started.elapsed());

    // Closing standard input after the newline stops the service.
    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let output = child.wait_with_output().unwrap();
    Run {
        code: output.status.code().unwrap(),
        ready_after,
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[test]
fn starts_creates_its_databases_and_stops_cleanly() {
    let dir = TestDir::new("fresh");

    let run = run_console(&dir);

    assert_eq!(run.code, 0, "{}", run.stderr);
    let ready_after = run.ready_after.expect("the service reports it is ready");
    // RNF-06 allows 3 seconds, including loading signatures later on.
    assert!(ready_after < Duration::from_secs(3), "{ready_after:?}");
    assert!(dir.0.join("state.db").is_file());
    assert!(dir.0.join("cache.db").is_file());
    assert!(dir.0.join("quarantine").join("vault.key").is_file());

    let log = fs::read_to_string(dir.0.join("service.log")).unwrap();
    assert!(log.contains("starting og-service"), "{log}");
    assert!(log.contains("0 exclusions in force"), "{log}");
    assert!(log.contains("ready in "), "{log}");
    assert!(log.contains("stopped"), "{log}");
}

#[test]
fn starts_again_on_existing_data() {
    let dir = TestDir::new("restart");
    assert_eq!(run_console(&dir).code, 0);

    let run = run_console(&dir);

    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.ready_after.is_some());
}

#[test]
fn a_damaged_cache_is_recreated_and_logged() {
    let dir = TestDir::new("bad-cache");
    fs::create_dir_all(&dir.0).unwrap();
    fs::write(dir.0.join("cache.db"), b"not a database".repeat(300)).unwrap();

    let run = run_console(&dir);

    assert_eq!(run.code, 0, "{}", run.stderr);
    let log = fs::read_to_string(dir.0.join("service.log")).unwrap();
    assert!(log.contains("recreated"), "{log}");
}

#[test]
fn a_damaged_state_database_stops_the_start_and_is_left_untouched() {
    let dir = TestDir::new("bad-state");
    fs::create_dir_all(&dir.0).unwrap();
    let garbage = b"not a database".repeat(300);
    fs::write(dir.0.join("state.db"), &garbage).unwrap();

    let run = run_console(&dir);

    assert_ne!(run.code, 0);
    assert!(run.ready_after.is_none());
    assert!(run.stderr.contains("state.db"), "{}", run.stderr);
    assert_eq!(fs::read(dir.0.join("state.db")).unwrap(), garbage);
    let log = fs::read_to_string(dir.0.join("service.log")).unwrap();
    assert!(log.contains("state.db"), "{log}");
}

/// Replacing the key would make every quarantined file unrecoverable, so a
/// damaged one stops the start instead.
#[test]
fn a_damaged_vault_key_stops_the_start_and_is_left_untouched() {
    let dir = TestDir::new("bad-key");
    fs::create_dir_all(dir.0.join("quarantine")).unwrap();
    let key = dir.0.join("quarantine").join("vault.key");
    fs::write(&key, b"short").unwrap();

    let run = run_console(&dir);

    assert_ne!(run.code, 0);
    assert!(run.ready_after.is_none());
    assert!(run.stderr.contains("cuarentena"), "{}", run.stderr);
    assert_eq!(fs::read(&key).unwrap(), b"short");
}

/// Installs a signature package signed with the test key, which debug
/// builds trust, into a data folder.
fn install_signatures(dir: &TestDir) {
    use og_application::UpdateSignatures;
    use og_domain::Timestamp;
    use og_signatures::testing::{TEST_KEY_ID, test_signing_key};
    use og_signatures::{PartData, build_package, trusted_keys};
    use std::sync::Arc;

    fs::create_dir_all(&dir.0).unwrap();
    let package = build_package(
        5,
        Timestamp::parse("2026-11-23T10:00:00Z").unwrap(),
        TEST_KEY_ID,
        &test_signing_key(),
        &[PartData {
            name: "rules/core.yar".to_owned(),
            data: br#"rule Service_Test { strings: $m = "SERVICE-TEST" condition: $m }"#.to_vec(),
        }],
    )
    .unwrap();
    let state = Arc::new(og_infra_sqlite::StateDb::open(&dir.0.join("state.db")).unwrap());
    let folder =
        og_infra_update::SignatureFolder::open(&dir.0.join("signatures"), trusted_keys()).unwrap();
    UpdateSignatures::new(Arc::new(folder), state.clone(), state)
        .execute(&package, Timestamp::parse("2026-11-23T11:00:00Z").unwrap())
        .unwrap();
}

#[test]
fn without_signatures_it_starts_and_says_so() {
    let dir = TestDir::new("no-signatures");

    let run = run_console(&dir);

    assert_eq!(run.code, 0, "{}", run.stderr);
    let log = fs::read_to_string(dir.0.join("service.log")).unwrap();
    assert!(log.contains("no signatures installed"), "{log}");
}

/// HU-56: the service loads the compiled rules of the version in use.
#[test]
fn installed_signatures_are_loaded_at_start() {
    let dir = TestDir::new("signatures");
    install_signatures(&dir);

    let run = run_console(&dir);

    assert_eq!(run.code, 0, "{}", run.stderr);
    let log = fs::read_to_string(dir.0.join("service.log")).unwrap();
    assert!(log.contains("signatures version 5 loaded in"), "{log}");
    assert!(log.contains("(1 rules)"), "{log}");
    assert!(!log.contains("rebuilding"), "{log}");
}

/// HU-56: damaged compiled rules are discarded and rebuilt by a separate
/// process, then loaded.
#[test]
fn damaged_compiled_rules_are_rebuilt_by_the_helper() {
    let dir = TestDir::new("rebuild");
    install_signatures(&dir);
    let compiled = dir
        .0
        .join("signatures")
        .join("0000000005")
        .join("rules.sealed");
    fs::write(&compiled, b"tampered").unwrap();

    let run = run_console(&dir);

    assert_eq!(run.code, 0, "{}", run.stderr);
    let log = fs::read_to_string(dir.0.join("service.log")).unwrap();
    assert!(
        log.contains("compiled rules unusable, rebuilding them"),
        "{log}"
    );
    assert!(log.contains("signatures version 5 loaded in"), "{log}");
    assert_ne!(fs::read(&compiled).unwrap(), b"tampered");
}

#[test]
fn unknown_arguments_exit_with_2() {
    let output = Command::new(env!("CARGO_BIN_EXE_og-service"))
        .arg("bogus")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
}

/// HU-17, HU-18 and HU-15 through the service's pipe.
mod pipe {
    use super::*;
    use og_infra_ipc::{PipeClient, ServerCheck};
    use og_proto::{
        AddExclusion, CheckForUpdates, ErrorCode, GetStatus, ListEvents, Status, UpdateOutcome,
        UpdateResult, request, response,
    };
    use std::collections::HashMap;
    use std::net::TcpListener;
    use std::process::Child;

    /// The service running in console mode until stopped.
    struct Running {
        child: Child,
        pipe: String,
    }

    impl Running {
        fn start(dir: &TestDir) -> Self {
            let mut child = Command::new(env!("CARGO_BIN_EXE_og-service"))
                .arg("console")
                .arg("--data-dir")
                .arg(&dir.0)
                .arg("--pipe")
                .arg(dir.pipe())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut first_line = String::new();
            BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut first_line)
                .unwrap();
            assert!(first_line.starts_with("Servicio listo"), "{first_line}");
            Self {
                child,
                pipe: dir.pipe(),
            }
        }

        /// A client that checks the pipe is served by og-service itself.
        fn client(&self) -> PipeClient {
            let service = PathBuf::from(env!("CARGO_BIN_EXE_og-service"));
            PipeClient::connect(&self.pipe, &ServerCheck::Image(service)).unwrap()
        }

        fn stop(mut self) {
            let _ = self.child.stdin.take().unwrap().write_all(b"\n");
            let status = self.child.wait().unwrap();
            assert!(status.success());
        }
    }

    fn status(client: &mut PipeClient) -> Status {
        match client.call(request::Body::GetStatus(GetStatus {})).unwrap() {
            response::Body::Status(status) => status,
            other => panic!("unexpected response {other:?}"),
        }
    }

    fn check_for_updates(client: &mut PipeClient) -> UpdateResult {
        match client
            .call(request::Body::CheckForUpdates(CheckForUpdates {}))
            .unwrap()
        {
            response::Body::Update(result) => result,
            other => panic!("unexpected response {other:?}"),
        }
    }

    #[test]
    fn the_dashboard_status_is_served() {
        let dir = TestDir::new("pipe-status");
        let service = Running::start(&dir);

        let status = status(&mut service.client());

        assert_eq!(status.service_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(status.protocol, og_proto::PROTOCOL_VERSION);
        assert_eq!(status.signatures, None);
        assert!(!status.real_time_protection);
        assert_eq!(status.quarantined_items, 0);
        service.stop();
    }

    /// RF-09: signatures published more than 7 days ago are reported as
    /// stale. The test package was published on 2026-11-23.
    #[test]
    fn old_signatures_are_reported_as_stale() {
        let dir = TestDir::new("pipe-stale");
        install_signatures(&dir);
        let service = Running::start(&dir);

        let signatures = status(&mut service.client()).signatures.unwrap();

        assert_eq!(signatures.version, 5);
        assert_eq!(signatures.rules_count, 1);
        assert!(signatures.age_days > 7, "{}", signatures.age_days);
        assert!(signatures.stale);
        service.stop();
    }

    /// HU-18: changing the protection needs an elevated administrator,
    /// and a refusal is recorded. The test checks whichever case applies
    /// to the session running it.
    #[test]
    fn changing_the_protection_needs_an_elevated_administrator() {
        let dir = TestDir::new("pipe-authorization");
        let service = Running::start(&dir);
        let mut client = service.client();

        let added = client
            .call(request::Body::AddExclusion(AddExclusion {
                kind: "extension".to_owned(),
                value: "log".to_owned(),
                note: None,
            }))
            .unwrap();
        let events = match client
            .call(request::Body::ListEvents(ListEvents {
                kind: Some("config".to_owned()),
                ..ListEvents::default()
            }))
            .unwrap()
        {
            response::Body::Events(events) => events,
            other => panic!("unexpected response {other:?}"),
        };

        let actions: Vec<&str> = events
            .events
            .iter()
            .filter_map(|event| event.action.as_deref())
            .collect();
        if og_infra_windows::is_elevated() {
            assert!(matches!(added, response::Body::Exclusion(_)), "{added:?}");
            assert_eq!(actions, ["exclusion_added"]);
        } else {
            let response::Body::Error(failure) = added else {
                panic!("a standard user changed the protection: {added:?}");
            };
            assert_eq!(failure.code(), ErrorCode::NotAuthorized);
            assert_eq!(actions, ["request_denied"]);
            assert!(
                events.events[0]
                    .actor
                    .as_deref()
                    .unwrap()
                    .starts_with("S-1-")
            );
        }
        service.stop();
    }

    #[test]
    fn without_an_update_address_nothing_is_checked() {
        let dir = TestDir::new("pipe-no-updates");
        let service = Running::start(&dir);

        let result = check_for_updates(&mut service.client());

        assert_eq!(result.outcome(), UpdateOutcome::NotConfigured);
        service.stop();
    }

    /// Serves fixed paths over HTTP on a free local port.
    fn http_server(routes: HashMap<String, Vec<u8>>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(&stream);
                let mut request_line = String::new();
                let _ = reader.read_line(&mut request_line);
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty() {
                    line.clear();
                }
                let path = request_line.split_whitespace().nth(1).unwrap_or("/");
                let (status, body) = match routes.get(path) {
                    Some(body) => ("200 OK", body.clone()),
                    None => ("404 Not Found", Vec::new()),
                };
                let mut stream = &stream;
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&body);
            }
        });
        port
    }

    /// HU-15: the service downloads a newer package, installs it in a
    /// helper process and starts using it without restarting.
    #[test]
    fn a_newer_package_is_downloaded_installed_and_used() {
        use og_domain::{
            EventData, EventKind, SETTING_UPDATE_URL, SettingStore, Severity, Timestamp,
        };
        use og_signatures::testing::{TEST_KEY_ID, test_signing_key};
        use og_signatures::{PartData, build_package};
        use sha2::Digest;

        let dir = TestDir::new("pipe-update");
        install_signatures(&dir);
        let package = build_package(
            6,
            Timestamp::from_system_time(std::time::SystemTime::now()),
            TEST_KEY_ID,
            &test_signing_key(),
            &[PartData {
                name: "rules/core.yar".to_owned(),
                data: b"rule A { condition: false }\nrule B { condition: false }".to_vec(),
            }],
        )
        .unwrap();
        let sha256 = og_domain::Sha256::from_bytes(sha2::Sha256::digest(&package).into());
        let packages = http_server(HashMap::from([("/6.ogsig".to_owned(), package)]));
        let index = format!(
            "oxideguard-update 1\nversion 6\npackage http://127.0.0.1:{packages}/6.ogsig\n\
             sha256 {sha256}\n"
        );
        let indexes = http_server(HashMap::from([("/latest".to_owned(), index.into_bytes())]));
        og_infra_sqlite::StateDb::open(&dir.0.join("state.db"))
            .unwrap()
            .set_setting(
                SETTING_UPDATE_URL,
                Some(&format!("http://127.0.0.1:{indexes}/latest")),
                Timestamp::from_unix_seconds(0),
                &EventData::new(
                    Timestamp::from_unix_seconds(0),
                    EventKind::Config,
                    Severity::Warning,
                ),
            )
            .unwrap();
        let service = Running::start(&dir);
        let mut client = service.client();

        let first = check_for_updates(&mut client);
        let after = status(&mut client).signatures.unwrap();
        let second = check_for_updates(&mut client);

        assert_eq!(first.outcome(), UpdateOutcome::Installed, "{first:?}");
        assert_eq!(first.version, Some(6));
        assert_eq!(after.version, 6);
        assert_eq!(after.rules_count, 2);
        assert!(!after.stale);
        assert_eq!(second.outcome(), UpdateOutcome::UpToDate);
        assert!(!dir.0.join("downloads").join("6.ogsig").exists());
        service.stop();
    }
}
