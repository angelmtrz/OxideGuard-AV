//! OxideGuard AV background service.
//!
//! Without arguments it runs as a Windows service, started by the system.
//! The other commands install it, remove it, or run it in a console for
//! development.

mod core;
mod log;
mod signatures;
#[cfg(windows)]
mod windows;

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
Uso:
  og-service                        Ejecutar como servicio de Windows (lo inicia el sistema)
  og-service install                Instalar e iniciar el servicio (requiere administrador)
  og-service uninstall              Detener y eliminar el servicio (requiere administrador)
  og-service console [--data-dir <RUTA>]
                                    Ejecutar en esta consola hasta pulsar Intro
  og-service compile-signatures --data-dir <RUTA>
                                    Uso interno: recompilar las firmas en uso
  og-service --help                 Mostrar esta ayuda
  og-service --version              Mostrar la version";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let args: Vec<&str> = match args.iter().map(|arg| arg.to_str()).collect() {
        Some(args) => args,
        None => return usage_error("argumento no valido"),
    };

    match args.as_slice() {
        [] => run_as_service(),
        ["--help" | "-h"] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        ["--version" | "-V"] => {
            println!("og-service {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["install"] => report(manage(Management::Install)),
        ["uninstall"] => report(manage(Management::Uninstall)),
        ["console"] => report(console(core::default_data_dir())),
        ["console", "--data-dir", dir] => report(console(PathBuf::from(dir))),
        [signatures::COMPILE_COMMAND, "--data-dir", dir] => {
            report(signatures::compile(&PathBuf::from(dir)))
        }
        _ => usage_error("argumentos no reconocidos"),
    }
}

enum Management {
    Install,
    Uninstall,
}

fn usage_error(message: &str) -> ExitCode {
    eprintln!("og-service: {message}\n\n{USAGE}");
    ExitCode::from(2)
}

fn report(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("og-service: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Runs the service in the foreground, for development and tests.
fn console(data_dir: PathBuf) -> Result<(), String> {
    let core = core::Core::start(&data_dir)?;

    // Written without `println!`, which panics if the console has gone away:
    // losing the console must not bring the service down.
    let mut stdout = std::io::stdout();
    let _ = writeln!(stdout, "Servicio listo. Datos en {}", data_dir.display());
    let _ = writeln!(stdout, "Pulsa Intro para detenerlo.");
    let _ = stdout.flush();

    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);

    core.stop();
    Ok(())
}

#[cfg(windows)]
fn run_as_service() -> ExitCode {
    match windows::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!(
                "og-service: {message}\n\nSin argumentos, este programa solo puede iniciarlo \
                 el sistema como servicio. Usa `og-service console` para ejecutarlo a mano."
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn manage(action: Management) -> Result<(), String> {
    match action {
        Management::Install => windows::install(),
        Management::Uninstall => windows::uninstall(),
    }
}

#[cfg(not(windows))]
fn run_as_service() -> ExitCode {
    usage_error("el servicio solo funciona en Windows")
}

#[cfg(not(windows))]
fn manage(_action: Management) -> Result<(), String> {
    Err("el servicio solo funciona en Windows".to_owned())
}
