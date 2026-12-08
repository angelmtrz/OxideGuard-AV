//! System lookups for the scan jobs (HU-19), checked against this machine.
#![cfg(windows)]

use std::path::PathBuf;
use std::process::Command;

use og_infra_windows::{enter_background_mode, fixed_drives, user_profile};

/// The SID of the user running the tests, read with a system tool.
fn current_sid() -> String {
    let output = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .rsplit(',')
        .next()
        .unwrap()
        .trim_matches('"')
        .to_owned()
}

#[test]
fn the_system_drive_is_a_fixed_drive() {
    let system_drive = std::env::var("SystemDrive").unwrap();

    let drives = fixed_drives();

    assert!(
        drives.contains(&PathBuf::from(format!(r"{system_drive}\"))),
        "{drives:?}"
    );
}

#[test]
fn the_profile_of_the_current_user_is_found() {
    let expected = std::env::var("USERPROFILE").unwrap();

    let profile = user_profile(&current_sid()).unwrap();

    assert_eq!(
        profile.to_string_lossy().to_lowercase(),
        expected.to_lowercase()
    );
}

#[test]
fn malformed_or_unknown_sids_have_no_profile() {
    for sid in [
        "",
        "S-1-5-21",
        r"S-1-5-21-1\..\..\Policies",
        "S-1-5-21-1-2-3-999999",
        "not a sid",
    ] {
        assert_eq!(user_profile(sid), None, "{sid}");
    }
}

#[test]
fn a_thread_can_enter_background_mode() {
    let entered = std::thread::spawn(enter_background_mode).join().unwrap();

    assert!(entered);
}
