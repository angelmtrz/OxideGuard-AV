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

/// HU-57: each threat line ends with the author and the link of the rule.
#[test]
fn a_threat_shows_the_author_and_link_of_its_rule() {
    let fixture = Fixture::new();
    fs::write(
        &fixture.rules,
        format!(
            r#"rule Attributed {{
                meta:
                    author = "Ana Analyst"
                    source_url = "https://example.com/rules/a.yar"
                strings:
                    $m = "{MARKER}"
                condition:
                    $m
            }}"#
        ),
    )
    .unwrap();
    let threat = fixture.target.write("evil.bin", MARKER.as_bytes());

    let run = fixture.scan(&[]);

    let line = format!(
        "AMENAZA\tAttributed\t{}\t{}\tAna Analyst\thttps://example.com/rules/a.yar",
        sha256_hex(MARKER.as_bytes()),
        threat.display()
    );
    assert!(run.stdout.contains(&line), "{}", run.stdout);
}

/// SHA-256 of `data` in hexadecimal, computed with the system's certutil so
/// the test does not depend on the code under test.
fn sha256_hex(data: &[u8]) -> String {
    let dir = TestDir::new();
    let path = dir.write("data.bin", data);
    let output = Command::new("certutil")
        .args(["-hashfile", path.to_str().unwrap(), "SHA256"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .nth(1)
        .unwrap()
        .trim()
        .replace(' ', "")
        .to_lowercase()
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

/// Acceptance tests for HU-09 (history), HU-10 (exclusions) and HU-11
/// (quarantine), using a data folder of their own.
mod data_folder {
    use super::*;

    impl Fixture {
        fn data_dir(&self) -> String {
            self.support
                .path()
                .join("data")
                .to_str()
                .unwrap()
                .to_owned()
        }

        /// Runs a command that takes the data folder.
        fn manage(&self, args: &[&str]) -> Run {
            let data_dir = self.data_dir();
            let mut all = args.to_vec();
            all.extend(["--data-dir", data_dir.as_str()]);
            cli(&all)
        }

        fn scan_with_data(&self, extra: &[&str]) -> Run {
            let data_dir = self.data_dir();
            let mut all = vec!["--data-dir", data_dir.as_str()];
            all.extend(extra);
            self.scan(&all)
        }

        /// Files in the vault, without the key.
        fn vault_copies(&self) -> Vec<PathBuf> {
            let vault = self.support.path().join("data").join("quarantine");
            fs::read_dir(vault).map_or(Vec::new(), |entries| {
                entries
                    .map(|entry| entry.unwrap().path())
                    .filter(|path| !path.ends_with("vault.key"))
                    .collect()
            })
        }
    }

    fn malicious() -> Vec<u8> {
        format!("header {MARKER} trailer").into_bytes()
    }

    #[test]
    fn a_threat_is_quarantined_and_the_original_disappears() {
        let fixture = Fixture::new();
        let threat = fixture.target.write("downloads/evil.bin", &malicious());
        fixture.target.write("clean.txt", b"nothing");

        let run = fixture.scan_with_data(&["--quarantine"]);

        assert_eq!(run.code, 1, "{}", run.stderr);
        assert!(run.stdout.contains("AMENAZA\tOxideGuard_Test_Threat"));
        assert!(run.stdout.contains("CUARENTENA\t1\t"), "{}", run.stdout);
        assert!(!threat.exists());
        assert!(fixture.target.path().join("clean.txt").exists());

        let copies = fixture.vault_copies();
        assert_eq!(copies.len(), 1);
        let stored = fs::read(&copies[0]).unwrap();
        assert!(!stored.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()));

        let list = fixture.manage(&["quarantine", "list"]);
        assert_eq!(list.code, 0, "{}", list.stderr);
        assert!(
            list.stdout.starts_with("1\tquarantined\t"),
            "{}",
            list.stdout
        );
        assert!(list.stdout.contains("evil.bin"));
    }

    #[test]
    fn deleting_a_quarantined_file_empties_the_vault() {
        let fixture = Fixture::new();
        fixture.target.write("evil.bin", &malicious());
        fixture.scan_with_data(&["--quarantine"]);

        let delete = fixture.manage(&["quarantine", "delete", "1"]);
        let again = fixture.manage(&["quarantine", "delete", "1"]);

        assert_eq!(delete.code, 0, "{}", delete.stderr);
        assert!(fixture.vault_copies().is_empty());
        assert!(
            fixture
                .manage(&["quarantine", "list"])
                .stdout
                .starts_with("1\tdeleted\t")
        );
        assert_eq!(again.code, 2);
        assert!(again.stderr.contains("ya no esta en cuarentena"));
    }

    #[test]
    fn without_quarantine_the_threat_stays_and_is_recorded() {
        let fixture = Fixture::new();
        let threat = fixture.target.write("evil.bin", &malicious());

        let run = fixture.scan_with_data(&[]);
        let events = fixture.manage(&["events", "--kind", "detection"]);

        assert_eq!(run.code, 1);
        assert!(threat.exists());
        assert!(fixture.vault_copies().is_empty());
        assert!(
            events
                .stdout
                .contains("\tdetection\thigh\tnone\tOxideGuard_Test_Threat\t"),
            "{}",
            events.stdout
        );
        assert!(
            events.stdout.contains("Mostrados: 1 de 1"),
            "{}",
            events.stdout
        );
    }

    #[test]
    fn excluded_files_are_not_scanned_and_are_counted() {
        let fixture = Fixture::new();
        fixture.target.write("build/evil.bin", &malicious());
        fixture.target.write("logs/app.log", &malicious());
        let threat = fixture.target.write("other/evil.bin", &malicious());
        let build = fixture.target.path().join("build");

        let add_path = fixture.manage(&["exclusions", "add", "path", build.to_str().unwrap()]);
        let add_extension = fixture.manage(&["exclusions", "add", "extension", ".LOG"]);
        let run = fixture.scan_with_data(&["--quarantine"]);

        assert_eq!(add_path.code, 0, "{}", add_path.stderr);
        assert_eq!(add_extension.code, 0, "{}", add_extension.stderr);
        assert_eq!(run.code, 1, "{}", run.stderr);
        assert!(
            run.stdout
                .contains("Analizados: 1  Amenazas: 1  Omitidos: 0  En cache: 0  Excluidos: 2"),
            "{}",
            run.stdout
        );
        assert!(run.stderr.contains("EXCLUIDO\tpath\t"));
        assert!(run.stderr.contains("EXCLUIDO\textension\t"));
        assert!(!threat.exists());
        assert!(build.join("evil.bin").exists());
    }

    #[test]
    fn exclusions_that_cover_too_much_are_refused() {
        let fixture = Fixture::new();

        for (kind, value) in [
            ("path", r"C:\"),
            ("path", r"C:\Windows"),
            ("extension", "exe"),
        ] {
            let run = fixture.manage(&["exclusions", "add", kind, value]);

            assert_eq!(run.code, 2, "{value}");
            assert!(run.stderr.contains("demasiado amplia"), "{}", run.stderr);
        }
        assert_eq!(fixture.manage(&["exclusions", "list"]).stdout, "");
    }

    #[test]
    fn every_exclusion_change_is_in_the_history() {
        let fixture = Fixture::new();
        fixture.manage(&[
            "exclusions",
            "add",
            "extension",
            "log",
            "--note",
            "registros",
        ]);

        let list = fixture.manage(&["exclusions", "list"]);
        let remove = fixture.manage(&["exclusions", "remove", "1"]);
        let events = fixture.manage(&["events", "--kind", "config"]);

        assert!(
            list.stdout.starts_with("1\textension\tlog\t"),
            "{}",
            list.stdout
        );
        assert!(list.stdout.contains("registros"));
        assert_eq!(remove.code, 0, "{}", remove.stderr);
        assert_eq!(fixture.manage(&["exclusions", "list"]).stdout, "");
        let lines: Vec<&str> = events.stdout.lines().collect();
        assert!(
            lines[0].contains("\tconfig\twarning\texclusion_removed\t"),
            "{}",
            events.stdout
        );
        assert!(
            lines[1].contains("\tconfig\twarning\texclusion_added\t"),
            "{}",
            events.stdout
        );
        // Followed by the empty author and link columns of a non-detection.
        assert!(lines[1].ends_with("\textension: log\t\t"), "{}", lines[1]);
    }

    #[test]
    fn the_history_is_exported_as_csv() {
        let fixture = Fixture::new();
        fixture.target.write("evil.bin", &malicious());
        fixture.scan_with_data(&["--quarantine"]);
        let csv = fixture.support.path().join("events.csv");

        let export = fixture.manage(&["events", "--csv", csv.to_str().unwrap()]);
        let filtered = fixture.manage(&["events", "--severity", "high", "--until", "2000-01-01"]);

        assert_eq!(export.code, 0, "{}", export.stderr);
        assert!(
            export.stdout.contains("2 eventos exportados"),
            "{}",
            export.stdout
        );
        let content = fs::read_to_string(&csv).unwrap();
        assert!(content.starts_with("\u{feff}id,occurred_at,kind,severity,"));
        assert!(content.contains(",detection,high,"));
        assert!(content.contains(",quarantined,"));
        assert!(content.contains(",scan,info,"));
        assert!(filtered.stdout.contains("Mostrados: 0 de 0"));
    }

    /// HU-12. Restoring needs an elevated console. The tests check whichever
    /// case applies to the machine running them: here a developer's normal
    /// console, in CI an elevated runner.
    #[test]
    fn restoring_requires_an_administrator_and_gives_the_file_back() {
        let fixture = Fixture::new();
        let threat = fixture.target.write("downloads/tool.bin", &malicious());
        fixture.scan_with_data(&["--quarantine"]);
        assert!(!threat.exists());

        let run = fixture.manage(&["quarantine", "restore", "1", "--exclude-hash"]);
        let list = fixture.manage(&["quarantine", "list"]).stdout;

        if og_infra_windows::is_elevated() {
            assert_eq!(run.code, 0, "{}", run.stderr);
            assert_eq!(fs::read(&threat).unwrap(), malicious());
            assert!(list.starts_with("1\trestored\t"), "{list}");
            assert!(fixture.vault_copies().is_empty());
            // Excluded, so the next scan leaves it alone.
            let again = fixture.scan_with_data(&["--quarantine"]);
            assert_eq!(again.code, 0, "{}", again.stdout);
            assert!(threat.exists());
        } else {
            assert_eq!(run.code, 2);
            assert!(run.stderr.contains("administrador"), "{}", run.stderr);
            assert!(!threat.exists());
            assert!(list.starts_with("1\tquarantined\t"), "{list}");
            assert_eq!(fixture.vault_copies().len(), 1);
        }
    }
}

/// Acceptance tests for HU-14 and HU-56: signature packages installed in
/// the data folder. Debug builds trust the public test key, so the tests
/// sign their own packages.
mod installed_signatures {
    use super::*;
    use og_domain::Timestamp;
    use og_signatures::testing::{TEST_KEY_ID, test_signing_key};
    use og_signatures::{PartData, SigningKey, build_package};

    struct Setup {
        dir: TestDir,
        target: TestDir,
    }

    impl Setup {
        fn new() -> Self {
            Self {
                dir: TestDir::new(),
                target: TestDir::new(),
            }
        }

        fn data_dir(&self) -> String {
            self.dir.path().join("data").to_str().unwrap().to_owned()
        }

        fn package(&self, version: u64, key: &SigningKey, rules: &str) -> String {
            let parts = vec![
                PartData {
                    name: "rules/core.yar".to_owned(),
                    data: rules.as_bytes().to_vec(),
                },
                PartData {
                    name: "hashes.txt".to_owned(),
                    data: format!("{ABC_SHA256} Known.Hash\n").into_bytes(),
                },
            ];
            let package = build_package(
                version,
                Timestamp::parse("2026-11-23T10:00:00Z").unwrap(),
                TEST_KEY_ID,
                key,
                &parts,
            )
            .unwrap();
            let path = self.dir.path().join(format!("v{version}.ogsig"));
            fs::write(&path, package).unwrap();
            path.to_str().unwrap().to_owned()
        }

        fn update(&self, package: &str) -> Run {
            cli(&[
                "update",
                "--package",
                package,
                "--data-dir",
                &self.data_dir(),
            ])
        }

        fn scan(&self) -> Run {
            let target = self.target.path().to_str().unwrap().to_owned();
            cli(&["scan", &target, "--data-dir", &self.data_dir()])
        }
    }

    #[test]
    fn an_installed_package_is_used_to_scan() {
        let setup = Setup::new();
        setup
            .target
            .write("a.bin", format!("x {MARKER} x").as_bytes());
        setup.target.write("b.txt", b"abc");

        let update = setup.update(&setup.package(2_026_112_301, &test_signing_key(), RULES));
        let status = cli(&["signatures", "--data-dir", &setup.data_dir()]);
        let scan = setup.scan();

        assert_eq!(update.code, 0, "{}", update.stderr);
        assert!(
            update.stdout.contains("version 2026112301 (1 reglas)"),
            "{}",
            update.stdout
        );
        assert!(
            status.stdout.contains("Version 2026112301 (1 reglas)"),
            "{}",
            status.stdout
        );
        assert_eq!(scan.code, 1, "{}", scan.stderr);
        assert!(
            scan.stdout
                .contains("Firmas instaladas: version 2026112301")
        );
        assert!(scan.stdout.contains("AMENAZA\tOxideGuard_Test_Threat"));
        assert!(
            scan.stdout.contains("AMENAZA\tKnown.Hash"),
            "{}",
            scan.stdout
        );
    }

    /// RNF-12: an older or equal version is refused and the newer one stays.
    #[test]
    fn an_older_package_is_refused() {
        let setup = Setup::new();
        setup.update(&setup.package(5, &test_signing_key(), RULES));

        let older = setup.update(&setup.package(4, &test_signing_key(), RULES));
        let same = setup.update(&setup.package(5, &test_signing_key(), RULES));
        let status = cli(&["signatures", "--data-dir", &setup.data_dir()]);
        let events = cli(&[
            "events",
            "--kind",
            "update",
            "--data-dir",
            &setup.data_dir(),
        ]);

        assert_eq!(older.code, 2);
        assert!(older.stderr.contains("no es posterior"), "{}", older.stderr);
        assert_eq!(same.code, 2);
        assert!(status.stdout.starts_with("Version 5 "), "{}", status.stdout);
        assert!(
            events.stdout.contains("\tupdate\thigh\tupdate_rejected\t"),
            "{}",
            events.stdout
        );
    }

    /// Threat AM-10: a package signed with a key the program does not trust.
    #[test]
    fn a_package_from_an_unknown_key_is_refused() {
        let setup = Setup::new();
        let forged = setup.package(9, &SigningKey::generate().unwrap(), RULES);

        let run = setup.update(&forged);
        let status = cli(&["signatures", "--data-dir", &setup.data_dir()]);

        assert_eq!(run.code, 2);
        assert!(run.stderr.contains("paquete rechazado"), "{}", run.stderr);
        assert!(status.stdout.contains("No hay firmas instaladas"));
    }

    #[test]
    fn rules_that_do_not_compile_keep_the_previous_version() {
        let setup = Setup::new();
        setup.update(&setup.package(5, &test_signing_key(), RULES));

        let run = setup.update(&setup.package(6, &test_signing_key(), "rule Broken {"));
        let status = cli(&["signatures", "--data-dir", &setup.data_dir()]);

        assert_eq!(run.code, 2);
        assert!(run.stderr.contains("no compilan"), "{}", run.stderr);
        assert!(status.stdout.starts_with("Version 5 "), "{}", status.stdout);
    }

    /// HU-56: compiled rules that are gone or damaged are rebuilt from the
    /// signed package, and the scan goes on.
    #[test]
    fn damaged_compiled_rules_are_rebuilt() {
        let setup = Setup::new();
        setup
            .target
            .write("a.bin", format!("x {MARKER} x").as_bytes());
        setup.update(&setup.package(5, &test_signing_key(), RULES));
        let compiled = setup
            .dir
            .path()
            .join("data")
            .join("signatures")
            .join("0000000005")
            .join("rules.sealed");
        fs::write(&compiled, b"damaged").unwrap();

        let scan = setup.scan();

        assert_eq!(scan.code, 1, "{}", scan.stderr);
        assert!(scan.stdout.contains("AMENAZA\tOxideGuard_Test_Threat"));
        assert_ne!(fs::read(&compiled).unwrap(), b"damaged");
    }

    #[test]
    fn scanning_without_rules_or_installed_signatures_fails() {
        let setup = Setup::new();

        let run = setup.scan();

        assert_eq!(run.code, 2);
        assert!(
            run.stderr.contains("no hay firmas instaladas"),
            "{}",
            run.stderr
        );
    }
}

/// HU-18: `og-cli service`, the helper the interface runs elevated. The
/// service is played by a server in this test process.
#[cfg(windows)]
mod service {
    use super::*;
    use og_infra_ipc::{ClientIdentity, PipeServer, RequestHandler};
    use og_proto::{
        ErrorCode, Exclusion, Failure, Request, Response, SignatureStatus, Status, request,
        response,
    };
    use std::sync::{Arc, Mutex};

    /// Answers like the service would, and keeps the requests it got.
    struct FakeService {
        authorized: bool,
        requests: Mutex<Vec<request::Body>>,
    }

    impl RequestHandler for FakeService {
        fn handle(&self, request: Request, _client: &ClientIdentity) -> Response {
            let body = request.body.unwrap();
            self.requests.lock().unwrap().push(body.clone());
            let answer = match body {
                request::Body::GetStatus(_) => response::Body::Status(Status {
                    service_version: "9.9.9".to_owned(),
                    signatures: Some(SignatureStatus {
                        version: 2_026_112_301,
                        published_at: "2026-11-23T00:00:00Z".to_owned(),
                        rules_count: 5078,
                        age_days: 15,
                        stale: true,
                    }),
                    quarantined_items: 2,
                    ..Status::default()
                }),
                request::Body::AddExclusion(add) if self.authorized => {
                    response::Body::Exclusion(Exclusion {
                        id: 4,
                        kind: add.kind,
                        value: add.value,
                        ..Exclusion::default()
                    })
                }
                _ => response::Body::Error(Failure {
                    code: ErrorCode::NotAuthorized as i32,
                    message: "this operation needs an elevated administrator".to_owned(),
                }),
            };
            Response {
                id: request.id,
                body: Some(answer),
            }
        }
    }

    static NEXT: AtomicU32 = AtomicU32::new(0);

    fn start(authorized: bool) -> (String, Arc<FakeService>, PipeServer) {
        let pipe = format!(
            r"\\.\pipe\og-cli-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        let service = Arc::new(FakeService {
            authorized,
            requests: Mutex::new(Vec::new()),
        });
        let server = PipeServer::start(&pipe, service.clone()).unwrap();
        (pipe, service, server)
    }

    /// Runs `og-cli service`, trusting the test server (debug builds only).
    fn service_cli(pipe: &str, args: &[&str]) -> Run {
        run(Command::new(env!("CARGO_BIN_EXE_og-cli"))
            .arg("service")
            .args(args)
            .args(["--pipe", pipe])
            .env("OG_CLI_TRUST_ANY_SERVER", "1"))
    }

    #[test]
    fn status_is_shown() {
        let (pipe, _service, server) = start(true);

        let run = service_cli(&pipe, &["status"]);

        assert_eq!(run.code, 0, "{}", run.stderr);
        assert!(run.stdout.contains("Servicio: version 9.9.9"));
        assert!(
            run.stdout
                .contains("Firmas: version 2026112301 (5078 reglas), publicadas 2026-11-23T00:00:00Z, hace 15 dias (ANTIGUAS)"),
            "{}",
            run.stdout
        );
        assert!(run.stdout.contains("En cuarentena: 2"));
        server.stop();
    }

    #[test]
    fn an_exclusion_is_sent_to_the_service() {
        let (pipe, service, server) = start(true);

        let run = service_cli(
            &pipe,
            &[
                "exclusions",
                "add",
                "path",
                r"C:\Proyectos\build",
                "--note",
                "obj",
            ],
        );

        assert_eq!(run.code, 0, "{}", run.stderr);
        assert!(
            run.stdout
                .contains(r"Exclusion 4 anadida: path C:\Proyectos\build")
        );
        let requests = service.requests.lock().unwrap();
        let request::Body::AddExclusion(sent) = &requests[0] else {
            panic!("{requests:?}");
        };
        assert_eq!(sent.kind, "path");
        assert_eq!(sent.value, r"C:\Proyectos\build");
        assert_eq!(sent.note.as_deref(), Some("obj"));
        drop(requests);
        server.stop();
    }

    /// The interface tells a refusal for lack of elevation by its exit
    /// code, so it can ask for elevation.
    #[test]
    fn a_refusal_for_lack_of_elevation_exits_with_3() {
        let (pipe, _service, server) = start(false);

        let run = service_cli(&pipe, &["quarantine", "delete", "1"]);

        assert_eq!(run.code, 3);
        assert!(
            run.stderr.contains("consola de administrador"),
            "{}",
            run.stderr
        );
        server.stop();
    }

    #[test]
    fn without_the_service_it_exits_with_2() {
        let run = service_cli(r"\\.\pipe\og-cli-test-nobody-here", &["status"]);

        assert_eq!(run.code, 2);
        assert!(run.stderr.contains("no esta en marcha"), "{}", run.stderr);
    }

    /// Without the test escape hatch, the command line only talks to the
    /// og-service.exe next to it, and this test process is not that.
    #[test]
    fn a_pipe_served_by_another_program_is_not_trusted() {
        let (pipe, service, server) = start(true);

        let run = cli(&["service", "status", "--pipe", &pipe]);

        assert_eq!(run.code, 2);
        assert!(
            run.stderr.contains("no es og-service.exe"),
            "{}",
            run.stderr
        );
        assert!(service.requests.lock().unwrap().is_empty());
        server.stop();
    }
}

/// HU-15: the update address is set in the data folder and audited.
mod settings {
    use super::*;

    #[test]
    fn the_update_address_is_set_audited_and_cleared() {
        let dir = TestDir::new();
        let data = dir.path().join("data");
        let data = data.to_str().unwrap();

        let set = cli(&[
            "settings",
            "update-url",
            "https://updates.example.com/oxideguard/latest",
            "--data-dir",
            data,
        ]);
        let cleared = cli(&["settings", "update-url", "--clear", "--data-dir", data]);
        let events = cli(&["events", "--kind", "config", "--data-dir", data]);

        assert_eq!(set.code, 0, "{}", set.stderr);
        assert!(
            set.stdout
                .contains("https://updates.example.com/oxideguard/latest")
        );
        assert_eq!(cleared.code, 0, "{}", cleared.stderr);
        assert_eq!(
            events.stdout.matches("setting_changed").count(),
            2,
            "{}",
            events.stdout
        );
        assert!(events.stdout.contains("update_url: (none)"));
    }

    #[test]
    fn an_insecure_address_is_refused() {
        let dir = TestDir::new();
        let data = dir.path().join("data");

        let run = cli(&[
            "settings",
            "update-url",
            "http://updates.example.com/latest",
            "--data-dir",
            data.to_str().unwrap(),
        ]);

        assert_eq!(run.code, 2);
        assert!(run.stderr.contains("https://"), "{}", run.stderr);
    }
}
