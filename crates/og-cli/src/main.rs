//! OxideGuard AV on-demand scanner (RF-15).
//!
//! Exit codes: 0 no threats found (or valid rules), 1 threats found, 2 the
//! operation could not run.

mod args;
mod check_rules;
mod data;
mod manage;
mod remote;
mod scan;

use std::process::ExitCode;

use args::Command;

/// Exit code when the scan could not run at all.
const EXIT_ERROR: u8 = 2;

fn main() -> ExitCode {
    match args::parse(std::env::args_os().skip(1)) {
        Ok(Command::Help) => {
            println!("{}", args::USAGE);
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("og-cli {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Command::Scan(options)) => scan::run(&options),
        Ok(Command::CheckRules(options)) => check_rules::run(&options),
        Ok(Command::Exclusions(data_dir, command)) => manage::exclusions(&data_dir, &command),
        Ok(Command::Events(options)) => manage::events(&options),
        Ok(Command::Quarantine(data_dir, command)) => manage::quarantine(&data_dir, &command),
        Ok(Command::Update { data_dir, package }) => manage::update(&data_dir, &package),
        Ok(Command::Signatures(data_dir)) => manage::signatures(&data_dir),
        Ok(Command::Service { pipe, command }) => remote::run(&pipe, &command),
        Ok(Command::SetUpdateUrl { data_dir, url }) => {
            remote::set_update_url(&data_dir, url.as_deref())
        }
        Err(message) => {
            eprintln!("og-cli: {message}\n\n{}", args::USAGE);
            ExitCode::from(EXIT_ERROR)
        }
    }
}
