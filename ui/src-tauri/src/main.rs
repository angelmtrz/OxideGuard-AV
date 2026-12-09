//! OxideGuard's window (HU-20). It shows what the service says and asks it
//! for things; it decides nothing (docs/03-ui.md). It is not resident: it
//! opens on demand and closing it does not stop the protection (RNF-08).

// No console window behind the application in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;

fn main() {
    let result = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            commands::status,
            commands::events,
            commands::quarantine,
            commands::exclusions,
            commands::check_for_updates,
            commands::start_scan,
            commands::start_custom_scan,
            commands::control_scan,
            commands::export_events,
            commands::delete_quarantined,
            commands::restore_quarantined,
            commands::add_exclusion,
            commands::remove_exclusion,
        ])
        .run(tauri::generate_context!());
    if let Err(error) = result {
        eprintln!("OxideGuard: {error}");
        std::process::exit(1);
    }
}
