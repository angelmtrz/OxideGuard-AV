//! Acceptance tests for HU-04: runs the real `og-cli` binary on temporary
//! folders and checks its output and exit codes.
//!
//! The samples use a harmless marker instead of EICAR, so the antivirus on the
//! machine running the tests does not interfere with the files on disk.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

const MARKER: &str = "OXIDEGUARD-TEST-THREAT-MARKER";

const RULES: &str = r#"
rule OxideGuard_Test_Threat {
    strings:
        $marker = "OXIDEGUARD-TEST-THREAT-MARKER"
    condition:
        $marker
}
"#;

const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

static NEXT_ID: AtomicU32 = AtomicU32::new(0);

/// A temporary folder, deleted when dropped.
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let name = format!("og-cli-test-{}-{id}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, relative: &str, content: &[u8]) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A folder to scan plus a rules file kept outside it.
struct Fixture {
    target: TestDir,
    support: TestDir,
    rules: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let support = TestDir::new();
        let rules = support.write("rules.yar", RULES.as_bytes());
        Self {
            target: TestDir::new(),
            support,
            rules,
        }
    }

    fn scan(&self, extra: &[&str]) -> Run {
        run(Command::new(env!("CARGO_BIN_EXE_og-cli"))
            .arg("scan")
            .arg(self.target.path())
            .arg("--rules")
            .arg(&self.rules)
            .args(extra))
    }
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(command: &mut Command) -> Run {
    let Output {
        status,
        stdout,
        stderr,
    } = command.output().unwrap();
    Run {
        code: status.code().unwrap(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    }
}

fn cli(args: &[&str]) -> Run {
    run(Command::new(env!("CARGO_BIN_EXE_og-cli")).args(args))
}

#[test]
fn a_clean_folder_exits_with_0() {
    let fixture = Fixture::new();
    fixture.target.write("a.txt", b"nothing to see");
    fixture.target.write("sub/b.txt", b"here either");

    let run = fixture.scan(&[]);

    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(
        run.stdout
            .contains("Analizados: 2  Amenazas: 0  Omitidos: 0")
    );
}

#[test]
fn a_threat_in_a_subfolder_is_reported_and_exits_with_1() {
    let fixture = Fixture::new();
    fixture.target.write("clean.txt", b"nothing to see");
    let infected = fixture
        .target
        .write("deep/down/sample.bin", format!("xx{MARKER}xx").as_bytes());

    let run = fixture.scan(&[]);

    assert_eq!(run.code, 1, "{}", run.stderr);
    let line = run
        .stdout
        .lines()
        .find(|line| line.starts_with("AMENAZA\t"))
        .expect("a threat line");
    let fields: Vec<_> = line.split('\t').collect();
    assert_eq!(fields[1], "OxideGuard_Test_Threat");
    assert_eq!(fields[2].len(), 64);
    assert_eq!(Path::new(fields[3]), infected);
    assert!(
        run.stdout
            .contains("Analizados: 2  Amenazas: 1  Omitidos: 0")
    );
}

#[test]
fn a_single_file_can_be_scanned() {
    let fixture = Fixture::new();
    let infected = fixture.target.write("sample.bin", MARKER.as_bytes());

    let run = cli(&[
        "scan",
        infected.to_str().unwrap(),
        "--rules",
        fixture.rules.to_str().unwrap(),
    ]);

    assert_eq!(run.code, 1, "{}", run.stderr);
    assert!(run.stdout.contains("Analizados: 1  Amenazas: 1"));
}

#[test]
fn a_known_hash_is_reported_with_its_name() {
    let fixture = Fixture::new();
    fixture.target.write("abc.txt", b"abc");
    let hashes = fixture.support.write(
        "hashes.txt",
        format!("# test list\n{ABC_SHA256} Known.Test.Malware\n").as_bytes(),
    );

    let run = fixture.scan(&["--hashes", hashes.to_str().unwrap()]);

    assert_eq!(run.code, 1, "{}", run.stderr);
    assert!(
        run.stdout
            .contains(&format!("AMENAZA\tKnown.Test.Malware\t{ABC_SHA256}\t"))
    );
}

#[test]
fn a_file_over_the_size_limit_is_skipped_and_reported() {
    let fixture = Fixture::new();
    let mut big = vec![b'x'; 1024 * 1024 + 1];
    big.extend_from_slice(MARKER.as_bytes());
    fixture.target.write("big.bin", &big);

    let run = fixture.scan(&["--max-size-mb", "1"]);

    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(
        run.stdout
            .contains("Analizados: 0  Amenazas: 0  Omitidos: 1")
    );
    assert!(run.stderr.contains("OMITIDO\t"));
    assert!(run.stderr.contains("big.bin"));
}

#[test]
fn quiet_hides_skipped_files_but_still_counts_them() {
    let fixture = Fixture::new();
    fixture
        .target
        .write("big.bin", &vec![b'x'; 1024 * 1024 + 1]);

    let run = fixture.scan(&["--max-size-mb", "1", "--quiet"]);

    assert_eq!(run.code, 0);
    assert!(run.stdout.contains("Omitidos: 1"));
    assert!(run.stderr.is_empty(), "{}", run.stderr);
}

#[cfg(windows)]
#[test]
fn a_junction_is_not_followed() {
    let fixture = Fixture::new();
    fixture.target.write("clean.txt", b"nothing to see");
    let outside = TestDir::new();
    outside.write("sample.bin", MARKER.as_bytes());
    let junction = fixture.target.path().join("junction");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(outside.path())
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "could not create the junction");

    let run = fixture.scan(&[]);

    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(
        run.stdout
            .contains("Analizados: 1  Amenazas: 0  Omitidos: 1")
    );
    assert!(run.stderr.contains("junction"));
}

#[test]
fn a_missing_target_exits_with_2() {
    let fixture = Fixture::new();
    let missing = fixture.target.path().join("missing");

    let run = cli(&[
        "scan",
        missing.to_str().unwrap(),
        "--rules",
        fixture.rules.to_str().unwrap(),
    ]);

    assert_eq!(run.code, 2);
    assert!(run.stderr.contains("missing"));
}

#[test]
fn rules_that_do_not_compile_exit_with_2() {
    let fixture = Fixture::new();
    fixture.target.write("a.txt", b"nothing to see");
    let broken = fixture.support.write(
        "broken.yar",
        b"rule Broken { condition: unknown_identifier }",
    );

    let run = cli(&[
        "scan",
        fixture.target.path().to_str().unwrap(),
        "--rules",
        broken.to_str().unwrap(),
    ]);

    assert_eq!(run.code, 2);
    assert!(run.stderr.contains("no compilan"));
}

#[test]
fn a_malformed_hash_list_exits_with_2() {
    let fixture = Fixture::new();
    fixture.target.write("a.txt", b"nothing to see");
    let hashes = fixture.support.write("hashes.txt", b"not-a-hash Name\n");

    let run = fixture.scan(&["--hashes", hashes.to_str().unwrap()]);

    assert_eq!(run.code, 2);
    assert!(run.stderr.contains("line 1"));
}

/// The cache needs a file system that identifies file versions (NTFS), so
/// these tests only apply on Windows.
#[cfg(windows)]
mod cache {
    use super::*;

    fn cache_arg(fixture: &Fixture) -> String {
        fixture
            .support
            .path()
            .join("cache.db")
            .to_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn unchanged_clean_files_come_from_the_cache_on_the_second_scan() {
        let fixture = Fixture::new();
        fixture.target.write("a.txt", b"nothing to see");
        fixture.target.write("sub/b.txt", b"here either");
        let cache = cache_arg(&fixture);

        let first = fixture.scan(&["--cache", &cache]);
        let second = fixture.scan(&["--cache", &cache]);

        assert_eq!(first.code, 0, "{}", first.stderr);
        assert!(
            first
                .stdout
                .contains("Analizados: 2  Amenazas: 0  Omitidos: 0  En cache: 0")
        );
        assert_eq!(second.code, 0, "{}", second.stderr);
        assert!(
            second
                .stdout
                .contains("Analizados: 2  Amenazas: 0  Omitidos: 0  En cache: 2")
        );
    }

    /// A file found clean and later replaced by malware must be detected,
    /// even when its size and date are put back.
    #[test]
    fn a_cached_file_that_becomes_malicious_is_detected() {
        let fixture = Fixture::new();
        let clean = format!("{}-padding", "x".repeat(MARKER.len()));
        let path = fixture.target.write("document.txt", clean.as_bytes());
        let original_time = fs::metadata(&path).unwrap().modified().unwrap();
        let cache = cache_arg(&fixture);
        assert_eq!(fixture.scan(&["--cache", &cache]).code, 0);

        let infected = format!("{MARKER}-padding");
        assert_eq!(infected.len(), clean.len());
        fs::write(&path, infected.as_bytes()).unwrap();
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(original_time)
            .unwrap();
        let run = fixture.scan(&["--cache", &cache]);

        assert_eq!(run.code, 1, "{}", run.stdout);
        assert!(run.stdout.contains("Amenazas: 1  Omitidos: 0  En cache: 0"));
    }

    #[test]
    fn new_rules_are_applied_to_files_cached_with_the_old_ones() {
        let fixture = Fixture::new();
        fixture
            .target
            .write("a.txt", b"contains a NEW-PATTERN inside");
        let cache = cache_arg(&fixture);
        assert_eq!(fixture.scan(&["--cache", &cache]).code, 0);

        let new_rules = fixture.support.write(
            "new.yar",
            br#"rule New_Threat { strings: $a = "NEW-PATTERN" condition: $a }"#,
        );
        let run = cli(&[
            "scan",
            fixture.target.path().to_str().unwrap(),
            "--rules",
            new_rules.to_str().unwrap(),
            "--cache",
            &cache,
        ]);

        assert_eq!(run.code, 1, "{}", run.stdout);
        assert!(run.stdout.contains("AMENAZA\tNew_Threat\t"));
    }

    #[test]
    fn a_new_hash_list_is_applied_to_files_cached_without_it() {
        let fixture = Fixture::new();
        fixture.target.write("abc.txt", b"abc");
        let cache = cache_arg(&fixture);
        assert_eq!(fixture.scan(&["--cache", &cache]).code, 0);

        let hashes = fixture.support.write(
            "hashes.txt",
            format!("{ABC_SHA256} Known.Test.Malware\n").as_bytes(),
        );
        let run = fixture.scan(&["--cache", &cache, "--hashes", hashes.to_str().unwrap()]);

        assert_eq!(run.code, 1, "{}", run.stdout);
        assert!(run.stdout.contains("AMENAZA\tKnown.Test.Malware\t"));
    }

    #[test]
    fn a_malicious_file_is_reported_on_every_scan() {
        let fixture = Fixture::new();
        fixture.target.write("sample.bin", MARKER.as_bytes());
        let cache = cache_arg(&fixture);

        let first = fixture.scan(&["--cache", &cache]);
        let second = fixture.scan(&["--cache", &cache]);

        assert_eq!(first.code, 1);
        assert_eq!(second.code, 1);
        assert!(
            second
                .stdout
                .contains("Amenazas: 1  Omitidos: 0  En cache: 0")
        );
    }

    #[test]
    fn a_damaged_cache_file_is_replaced_and_the_scan_runs() {
        let fixture = Fixture::new();
        fixture.target.write("a.txt", b"nothing to see");
        let cache = fixture
            .support
            .write("cache.db", &b"not a database".repeat(300));

        let run = fixture.scan(&["--cache", cache.to_str().unwrap()]);

        assert_eq!(run.code, 0, "{}", run.stderr);
        assert!(run.stdout.contains("Analizados: 1  Amenazas: 0"));
        assert!(run.stderr.contains("se ha creado de nuevo"));
    }
}

#[test]
fn check_rules_counts_valid_rules_and_exits_with_0() {
    let fixture = Fixture::new();

    let run = cli(&["check-rules", "--rules", fixture.rules.to_str().unwrap()]);

    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stdout.contains("Reglas: 1  Archivos: 1"));
}

#[test]
fn check_rules_exits_with_2_when_the_rules_do_not_compile() {
    let fixture = Fixture::new();
    let broken = fixture.support.write(
        "broken.yar",
        b"rule Broken { condition: unknown_identifier }",
    );

    let run = cli(&["check-rules", "--rules", broken.to_str().unwrap()]);

    assert_eq!(run.code, 2);
    assert!(run.stderr.contains("no compilan"));
}

#[test]
fn a_bad_command_line_exits_with_2_and_shows_the_usage() {
    let run = cli(&[]);

    assert_eq!(run.code, 2);
    assert!(run.stderr.contains("Uso:"));
}

#[test]
fn help_exits_with_0() {
    let run = cli(&["--help"]);

    assert_eq!(run.code, 0);
    assert!(run.stdout.contains("Codigos de salida"));
}
