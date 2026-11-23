use std::sync::atomic::{AtomicU32, Ordering};

use og_domain::{HashBlocklist, ScanEngine, Sha256, Timestamp};
use og_signatures::testing::{TEST_KEY_ID, test_signing_key};
use og_signatures::{PartData, SigningKey, build_package};

use super::*;

const MARKER: &str = "OXIDEGUARD-UPDATE-TEST-MARKER";
const KNOWN: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

static NEXT_ID: AtomicU32 = AtomicU32::new(0);

/// A temporary folder, deleted when dropped.
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("og-infra-update-test-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rule(name: &str) -> String {
    format!("rule {name} {{ strings: $m = \"{MARKER}\" condition: $m }}")
}

fn package_with(version: u64, key: &SigningKey, rules: &str, hashes: &str) -> Vec<u8> {
    let parts = vec![
        PartData {
            name: "rules/core.yar".to_owned(),
            data: rules.as_bytes().to_vec(),
        },
        PartData {
            name: "hashes.txt".to_owned(),
            data: hashes.as_bytes().to_vec(),
        },
    ];
    build_package(
        version,
        Timestamp::parse("2026-11-23T10:00:00Z").unwrap(),
        TEST_KEY_ID,
        key,
        &parts,
    )
    .unwrap()
}

fn package(version: u64) -> Vec<u8> {
    package_with(
        version,
        &test_signing_key(),
        &format!("{}\n{}", rule("Update_Test_A"), rule("Update_Test_B")),
        &format!("{KNOWN} Known.Malware\n"),
    )
}

fn folder(dir: &TestDir) -> SignatureFolder {
    let keys = vec![TrustedKey::of(&test_signing_key(), TEST_KEY_ID).unwrap()];
    SignatureFolder::open(&dir.0.join("signatures"), keys).unwrap()
}

/// Installs a package and returns the record the store would keep.
fn installed(folder: &SignatureFolder, package: &[u8]) -> SignatureVersion {
    let info = folder.inspect(package).unwrap();
    let files = folder.install(package).unwrap();
    let rules_count = files.rules_count();
    files.keep();
    SignatureVersion {
        version: info.version,
        package_sha256: info.package_sha256,
        rules_count,
        published_at: info.published_at,
        installed_at: info.published_at,
    }
}

/// Names in the signatures folder, sorted.
fn entries(dir: &TestDir) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir.0.join("signatures"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn version_file(dir: &TestDir, version: u64, file: &str) -> PathBuf {
    dir.0
        .join("signatures")
        .join(format!("{version:010}"))
        .join(file)
}

#[test]
fn an_installed_package_loads_and_detects() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    let package = package(2_026_112_301);

    let version = installed(&folder, &package);
    let loaded = folder.load(&version).unwrap();

    assert_eq!(version.rules_count, 2);
    assert_eq!(entries(&dir), ["2026112301", "compiled.key"]);
    let detections = loaded
        .engine
        .scan(format!("data {MARKER} data").as_bytes())
        .unwrap();
    assert_eq!(detections.len(), 2);
    assert_eq!(
        loaded.blocklist.lookup(&Sha256::from_hex(KNOWN).unwrap()),
        Some("Known.Malware".to_owned())
    );
    assert_eq!(
        loaded.signature_set,
        SignatureSetId::new(version.package_sha256)
    );
}

#[test]
fn no_rule_text_is_left_in_clear_on_disk() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    let version = installed(&folder, &package(1));

    for file in [PACKAGE_FILE, RULES_FILE, HASHES_FILE] {
        let content = fs::read(version_file(&dir, version.version, file)).unwrap();
        assert!(
            !content
                .windows(MARKER.len())
                .any(|window| window == MARKER.as_bytes()),
            "{file}"
        );
        assert!(
            !content
                .windows(KNOWN.len())
                .any(|window| window == KNOWN.as_bytes()),
            "{file}"
        );
    }
}

#[test]
fn inspect_reports_the_package_without_installing_it() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    let package = package(7);

    let info = folder.inspect(&package).unwrap();

    assert_eq!(info.version, 7);
    assert_eq!(
        info.published_at,
        Timestamp::parse("2026-11-23T10:00:00Z").unwrap()
    );
    assert!(entries(&dir).is_empty());
}

#[test]
fn an_undone_installation_leaves_nothing() {
    let dir = TestDir::new();
    let folder = folder(&dir);

    folder.install(&package(1)).unwrap().undo();

    assert_eq!(entries(&dir), ["compiled.key"]);
}

#[test]
fn a_package_signed_with_an_unknown_key_is_rejected_and_leaves_nothing() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    let forged = package_with(1, &SigningKey::generate().unwrap(), &rule("Forged"), "");

    let inspected = folder.inspect(&forged);
    let installed = folder.install(&forged).map(|_| ());

    assert!(matches!(inspected, Err(InstallError::Rejected(_))));
    assert!(matches!(installed, Err(InstallError::Rejected(_))));
    assert!(entries(&dir).is_empty());
}

#[test]
fn rules_that_do_not_compile_leave_nothing() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    let broken = package_with(1, &test_signing_key(), "rule Broken { condition: ", "");

    let result = folder.install(&broken).map(|_| ());

    assert!(
        matches!(result, Err(InstallError::Compile(_))),
        "{result:?}"
    );
    assert!(
        entries(&dir).iter().all(|name| name == KEY_FILE),
        "{:?}",
        entries(&dir)
    );
}

#[test]
fn a_malformed_hash_list_is_refused() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    let bad = package_with(1, &test_signing_key(), &rule("Ok"), "not a hash line\n");

    let result = folder.install(&bad).map(|_| ());

    assert!(
        matches!(&result, Err(InstallError::Compile(message)) if message.contains("hashes.txt")),
        "{result:?}"
    );
}

#[test]
fn a_leftover_folder_of_the_same_version_is_replaced() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    let leftover = dir.0.join("signatures").join("0000000003");
    fs::create_dir_all(&leftover).unwrap();
    fs::write(leftover.join("junk"), b"half written").unwrap();

    let version = installed(&folder, &package(3));

    assert!(!leftover.join("junk").exists());
    assert!(folder.load(&version).is_ok());
}

#[test]
fn missing_compiled_rules_are_rebuilt_from_the_package() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    let version = installed(&folder, &package(1));
    fs::remove_file(version_file(&dir, 1, RULES_FILE)).unwrap();

    let before = folder.load(&version).map(|_| ());
    let compiled = folder.compile(&version);
    let after = folder.load(&version);

    assert!(matches!(before, Err(LoadError::NeedsCompile(_))));
    assert_eq!(compiled, Ok(2));
    assert!(after.is_ok());
}

/// HU-56: a tampered compiled file is never handed to the engine.
#[test]
fn tampered_compiled_rules_are_refused() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    let version = installed(&folder, &package(1));
    let path = version_file(&dir, 1, RULES_FILE);
    let mut content = fs::read(&path).unwrap();
    let middle = content.len() / 2;
    content[middle] ^= 0x01;
    fs::write(&path, content).unwrap();

    let result = folder.load(&version).map(|_| ());

    assert!(matches!(result, Err(LoadError::NeedsCompile(_))));
}

/// Compiled rules of one version cannot be passed off as another's.
#[test]
fn compiled_rules_of_another_version_are_refused() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    installed(&folder, &package(1));
    let second = installed(&folder, &package(2));
    fs::copy(
        version_file(&dir, 1, RULES_FILE),
        version_file(&dir, 2, RULES_FILE),
    )
    .unwrap();

    let result = folder.load(&second).map(|_| ());

    assert!(matches!(result, Err(LoadError::NeedsCompile(_))));
}

#[test]
fn a_damaged_key_is_replaced_and_the_rules_recompiled() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    let version = installed(&folder, &package(1));
    fs::write(dir.0.join("signatures").join(KEY_FILE), b"broken").unwrap();

    let before = folder.load(&version).map(|_| ());
    folder.compile(&version).unwrap();

    assert!(matches!(before, Err(LoadError::NeedsCompile(_))));
    assert!(folder.load(&version).is_ok());
}

#[test]
fn a_package_swapped_on_disk_is_not_compiled() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    let version = installed(&folder, &package(1));
    // Validly signed, but not the package recorded as installed.
    fs::write(version_file(&dir, 1, PACKAGE_FILE), package(9)).unwrap();

    let result = folder.compile(&version);

    assert!(
        matches!(result, Err(InstallError::Rejected(_))),
        "{result:?}"
    );
}

#[test]
fn a_tampered_package_on_disk_is_not_compiled() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    let version = installed(&folder, &package(1));
    let path = version_file(&dir, 1, PACKAGE_FILE);
    let mut content = fs::read(&path).unwrap();
    let last = content.len() - 1;
    content[last] ^= 0x01;
    fs::write(&path, content).unwrap();

    let result = folder.compile(&version);

    assert!(matches!(result, Err(InstallError::Rejected(_))));
}

#[test]
fn only_the_listed_versions_are_kept() {
    let dir = TestDir::new();
    let folder = folder(&dir);
    for version in 1..=3 {
        installed(&folder, &package(version));
    }
    fs::create_dir(dir.0.join("signatures").join("staging-0011223344556677")).unwrap();
    fs::create_dir(dir.0.join("signatures").join("unrelated")).unwrap();

    folder.remove_others(&[3, 2]);

    assert_eq!(
        entries(&dir),
        ["0000000002", "0000000003", "compiled.key", "unrelated"]
    );
}
