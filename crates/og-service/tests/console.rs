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

#[test]
fn unknown_arguments_exit_with_2() {
    let output = Command::new(env!("CARGO_BIN_EXE_og-service"))
        .arg("bogus")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
}
