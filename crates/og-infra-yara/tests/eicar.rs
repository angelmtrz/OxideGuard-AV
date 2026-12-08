//! Acceptance tests for HU-02: the engine detects the EICAR test file and
//! reports rule compilation errors without panicking.

use og_domain::ScanEngine;
use og_infra_yara::YaraEngine;

/// Matches the fixed marker of the EICAR antivirus test file.
const EICAR_RULE: &str = r#"
rule EICAR_Test_File {
    meta:
        description = "EICAR antivirus test file"
    strings:
        $marker = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        filesize < 256 and $marker
}
"#;

/// The EICAR test file, assembled at run time.
///
/// It is split in two on purpose: a source file containing the complete
/// string could be quarantined by the antivirus on the developer's machine.
fn eicar_file() -> Vec<u8> {
    let head = r"X5O!P%@AP[4\PZX54(P^)7CC)7}";
    let tail = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    format!("{head}{tail}").into_bytes()
}

fn engine() -> YaraEngine {
    YaraEngine::from_sources([EICAR_RULE]).expect("the EICAR rule compiles")
}

#[test]
fn detects_the_eicar_test_file() {
    let detections = engine().scan(&eicar_file()).unwrap();

    assert_eq!(detections.len(), 1);
    assert_eq!(detections[0].rule, "EICAR_Test_File");
}

#[test]
fn clean_data_has_no_detections() {
    let detections = engine().scan(b"just some harmless text").unwrap();

    assert!(detections.is_empty());
}

#[test]
fn empty_data_has_no_detections() {
    let detections = engine().scan(b"").unwrap();

    assert!(detections.is_empty());
}

#[test]
fn a_broken_rule_is_reported_as_an_error() {
    let broken = "rule Broken { condition: this_identifier_does_not_exist }";

    let error = YaraEngine::from_sources([broken])
        .err()
        .expect("a rule with an unknown identifier must not compile");

    assert_eq!(error.messages.len(), 1);
    assert!(!error.messages[0].is_empty());
}

#[test]
fn every_broken_source_is_reported_and_no_engine_is_built() {
    let broken_a = "rule A { condition: unknown_a }";
    let broken_b = "rule B { condition: unknown_b }";

    let error = YaraEngine::from_sources([EICAR_RULE, broken_a, broken_b])
        .err()
        .expect("one broken source must prevent building the engine");

    assert_eq!(error.messages.len(), 2);
}

/// HU-56: saved rules give the same engine back.
#[test]
fn serialized_rules_detect_the_same() {
    let bytes = engine().serialize().unwrap();

    let loaded = YaraEngine::from_serialized(&bytes).unwrap();

    assert_eq!(loaded.rule_count(), 1);
    assert_eq!(
        loaded.scan(&eicar_file()).unwrap()[0].rule,
        "EICAR_Test_File"
    );
}

#[test]
fn damaged_serialized_rules_are_an_error() {
    let mut bytes = engine().serialize().unwrap();
    bytes.truncate(bytes.len() / 2);

    assert!(YaraEngine::from_serialized(&bytes).is_err());
    assert!(YaraEngine::from_serialized(b"not rules").is_err());
}

/// The engine id seals saved rules to one yara-x version. If it fell out of
/// step with Cargo.lock, rules saved by an older engine would be loaded by a
/// newer one.
#[test]
fn the_engine_id_matches_the_locked_yara_x_version() {
    let lock = include_str!("../../../Cargo.lock");
    let entry = lock
        .split("[[package]]")
        .find(|entry| entry.contains("\nname = \"yara-x\"\n"))
        .expect("yara-x is in Cargo.lock");
    let version = entry
        .lines()
        .find_map(|line| line.strip_prefix("version = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap();

    assert_eq!(og_infra_yara::ENGINE_ID, format!("yara-x {version}"));
}

const ATTRIBUTED_RULES: &str = r#"
rule With_Source {
    meta:
        author = "Ana Analyst"
        reference = "https://example.com/report"
        source_url = "https://github.com/example/rules/blob/main/a.yar"
        license = "Detection Rule License 1.1"
    strings:
        $m = "ATTRIBUTION-MARKER"
    condition:
        $m
}
rule With_Reference_Only {
    meta:
        author = "Bob"
        reference = "https://example.com/other"
    strings:
        $m = "ATTRIBUTION-MARKER"
    condition:
        $m
}
rule Without_Metadata {
    strings:
        $m = "ATTRIBUTION-MARKER"
    condition:
        $m
}
"#;

/// HU-57: every detection carries the author and the link of its rule.
#[test]
fn detections_carry_the_author_and_link_of_the_rule() {
    let engine = YaraEngine::from_sources([ATTRIBUTED_RULES]).unwrap();

    let detections = engine.scan(b"... ATTRIBUTION-MARKER ...").unwrap();

    let found: Vec<(&str, Option<&str>, Option<&str>)> = detections
        .iter()
        .map(|d| (d.rule.as_str(), d.author.as_deref(), d.reference.as_deref()))
        .collect();
    assert_eq!(
        found,
        [
            (
                "With_Source",
                Some("Ana Analyst"),
                Some("https://github.com/example/rules/blob/main/a.yar")
            ),
            (
                "With_Reference_Only",
                Some("Bob"),
                Some("https://example.com/other")
            ),
            ("Without_Metadata", None, None),
        ]
    );
}

#[test]
fn attributions_list_every_rule_with_its_licence() {
    let engine = YaraEngine::from_sources([ATTRIBUTED_RULES]).unwrap();

    let attributions = engine.attributions();

    assert_eq!(attributions.len(), 3);
    assert_eq!(
        attributions[0].license.as_deref(),
        Some("Detection Rule License 1.1")
    );
    assert_eq!(attributions[2].author, None);
}

/// Serialized rules keep their metadata.
#[test]
fn attributions_survive_serialization() {
    let engine = YaraEngine::from_sources([ATTRIBUTED_RULES]).unwrap();

    let loaded = YaraEngine::from_serialized(&engine.serialize().unwrap()).unwrap();

    assert_eq!(
        loaded.scan(b"ATTRIBUTION-MARKER").unwrap()[0]
            .author
            .as_deref(),
        Some("Ana Analyst")
    );
}
