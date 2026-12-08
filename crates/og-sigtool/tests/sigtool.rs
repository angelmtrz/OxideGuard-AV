//! Acceptance tests for HU-13: runs the real `og-sigtool` binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

use og_signatures::testing::{TEST_KEY_ID, test_signing_key};
use og_signatures::{PartKind, TrustedKey, verify_package};

const RULE: &str = r#"rule Sigtool_Test {
    meta:
        author = "Ana Analyst"
        license = "Detection Rule License 1.1"
        source_url = "https://example.com/rules/core.yar"
    strings:
        $m = "OXIDEGUARD-SIGTOOL-MARKER"
    condition:
        $m
}"#;
const HASH: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

static NEXT_ID: AtomicU32 = AtomicU32::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("og-sigtool-test-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, relative: &str, content: &[u8]) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn sigtool(args: &[&str]) -> Run {
    let Output {
        status,
        stdout,
        stderr,
    } = Command::new(env!("CARGO_BIN_EXE_og-sigtool"))
        .args(args)
        .output()
        .unwrap();
    Run {
        code: status.code().unwrap(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    }
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Rules, hashes, notices and the test key, ready for `build`.
fn sources(dir: &TestDir) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let rules = dir.write("src/rules/Core Rules.yar", RULE.as_bytes());
    dir.write(
        "src/rules/extra/more.yara",
        b"rule Second { condition: false }",
    );
    let hashes = dir.write(
        "src/hashes.txt",
        format!("{HASH} Known.Malware\n").as_bytes(),
    );
    let notices = dir.write("src/notices/DRL-1.1.md", b"Detection Rule License 1.1");
    let key = dir.write("keys/test.key", test_signing_key().to_text().as_bytes());
    (
        rules.parent().unwrap().to_owned(),
        hashes,
        notices.parent().unwrap().to_owned(),
        key,
    )
}

fn build(dir: &TestDir, version: &str, bad_hashes: Option<&[u8]>) -> Run {
    let (rules, hashes, notices, key) = sources(dir);
    if let Some(content) = bad_hashes {
        fs::write(&hashes, content).unwrap();
    }
    let out = dir.path("out.ogsig");
    let args = vec![
        "build",
        "--version",
        version,
        "--rules",
        text(&rules),
        "--hashes",
        text(&hashes),
        "--notices",
        text(&notices),
        "--published",
        "2026-11-23T10:00:00Z",
        "--key",
        text(&key),
        "--key-id",
        TEST_KEY_ID,
        "--out",
        text(&out),
    ];
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    sigtool(&args)
}

#[test]
fn a_built_package_verifies_with_the_signing_key() {
    let dir = TestDir::new();

    let run = build(&dir, "2026112301", None);

    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(
        run.stdout
            .contains("version 2026112301, 2 reglas en 2 archivos"),
        "{}",
        run.stdout
    );
    let package = fs::read(dir.path("out.ogsig")).unwrap();
    let key = TrustedKey::of(&test_signing_key(), TEST_KEY_ID).unwrap();
    let verified = verify_package(&package, &[key]).unwrap();
    let names: Vec<&str> = verified
        .manifest
        .parts
        .iter()
        .map(|part| part.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "rules/core_rules.yar",
            "rules/extra-more.yar",
            "notices/rule-attributions.md",
            "hashes.txt",
            "notices/drl-1.1.md"
        ]
    );
    assert_eq!(verified.parts_of(PartKind::Rules).count(), 2);
}

/// HU-57: the package carries the author, licence and source of each rule,
/// and the tool warns about rules that name no author.
#[test]
fn the_package_includes_the_rule_attributions() {
    let dir = TestDir::new();

    let run = build(&dir, "7", None);

    assert!(
        run.stdout.contains("Aviso: 1 reglas no tienen autor"),
        "{}",
        run.stdout
    );
    let package = fs::read(dir.path("out.ogsig")).unwrap();
    let key = TrustedKey::of(&test_signing_key(), TEST_KEY_ID).unwrap();
    let verified = verify_package(&package, &[key]).unwrap();
    let attributions = verified
        .parts
        .iter()
        .find(|part| part.name == "notices/rule-attributions.md")
        .map(|part| String::from_utf8(part.data.clone()).unwrap())
        .unwrap();
    assert!(attributions.contains("Este paquete contiene 2 reglas YARA"));
    assert!(attributions.contains(
        "| Sigtool_Test | Ana Analyst | Detection Rule License 1.1 | \
         https://example.com/rules/core.yar |"
    ));
    assert!(attributions.contains("| Second | - | - | - |"));
}

#[test]
fn a_notice_cannot_take_the_name_of_the_generated_file() {
    let dir = TestDir::new();
    dir.write("src/notices/rule-attributions.md", b"forged credits");

    let run = build(&dir, "7", None);

    assert_eq!(run.code, 2);
    assert!(!dir.path("out.ogsig").exists());
}

#[test]
fn verify_shows_the_content_of_a_valid_package() {
    let dir = TestDir::new();
    build(&dir, "7", None);

    let run = sigtool(&["verify", text(&dir.path("out.ogsig"))]);

    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stdout.contains("Version:   7"));
    assert!(run.stdout.contains("Firmado:   test"));
    assert!(run.stdout.contains("Reglas:    2"));
    assert!(run.stdout.contains("hashes.txt"));
}

#[test]
fn verify_refuses_a_package_from_another_key() {
    let dir = TestDir::new();
    build(&dir, "7", None);
    let other = og_signatures::SigningKey::generate().unwrap();

    let run = sigtool(&[
        "verify",
        text(&dir.path("out.ogsig")),
        "--public-key",
        "release-1",
        &other.public_key_text(),
    ]);

    assert_eq!(run.code, 1);
    assert!(run.stderr.contains("paquete no valido"), "{}", run.stderr);
}

#[test]
fn verify_refuses_a_modified_package() {
    let dir = TestDir::new();
    build(&dir, "7", None);
    let path = dir.path("out.ogsig");
    let mut package = fs::read(&path).unwrap();
    let last = package.len() - 1;
    package[last] ^= 0x01;
    fs::write(&path, package).unwrap();

    let run = sigtool(&["verify", text(&path)]);

    assert_eq!(run.code, 1);
}

#[test]
fn rules_that_do_not_compile_produce_no_package() {
    let dir = TestDir::new();
    dir.write("src/rules/broken.yar", b"rule Broken { condition: ");

    let run = build(&dir, "7", None);

    assert_eq!(run.code, 1);
    assert!(run.stderr.contains("no compilan"), "{}", run.stderr);
    assert!(!dir.path("out.ogsig").exists());
}

#[test]
fn a_malformed_hash_list_produces_no_package() {
    let dir = TestDir::new();

    let run = build(&dir, "7", Some(b"not a hash\n"));

    assert_eq!(run.code, 1);
    assert!(!dir.path("out.ogsig").exists());
}

#[test]
fn invalid_versions_and_key_ids_are_refused() {
    for (version, key_id) in [
        ("0", TEST_KEY_ID),
        ("10000000000", TEST_KEY_ID),
        ("abc", TEST_KEY_ID),
    ] {
        let dir = TestDir::new();
        let run = build(&dir, version, None);
        assert_eq!(run.code, 2, "{version} {key_id}");
    }
}

#[test]
fn keygen_creates_a_key_once_and_prints_its_public_line() {
    let dir = TestDir::new();
    let out = dir.path("release-1.key");

    let first = sigtool(&["keygen", "--id", "release-1", "--out", text(&out)]);
    let saved = fs::read_to_string(&out).unwrap();
    let second = sigtool(&["keygen", "--id", "release-1", "--out", text(&out)]);

    assert_eq!(first.code, 0, "{}", first.stderr);
    let key = og_signatures::SigningKey::from_text(&saved).unwrap();
    assert!(
        first
            .stdout
            .contains(&format!("release-1 {}", key.public_key_text()))
    );
    assert_eq!(second.code, 2);
    assert_eq!(fs::read_to_string(&out).unwrap(), saved);
}

#[test]
fn keygen_refuses_an_invalid_id_without_writing() {
    let dir = TestDir::new();
    let out = dir.path("bad.key");

    let run = sigtool(&["keygen", "--id", "Release 1", "--out", text(&out)]);

    assert_eq!(run.code, 2);
    assert!(!out.exists());
}
