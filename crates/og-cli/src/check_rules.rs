use std::process::ExitCode;
use std::time::Instant;

use og_infra_fs::load_rule_sources;
use og_infra_yara::YaraEngine;

use crate::EXIT_ERROR;
use crate::args::CheckRulesOptions;

/// Compiles the rules and reports how many there are and how long it took.
pub fn run(options: &CheckRulesOptions) -> ExitCode {
    let started = Instant::now();

    let sources = match load_rule_sources(&options.rules) {
        Ok(sources) => sources,
        Err(error) => {
            eprintln!("og-cli: {error}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let engine = match YaraEngine::from_sources(sources.iter().map(|source| source.text.as_str())) {
        Ok(engine) => engine,
        Err(error) => {
            eprintln!("og-cli: las reglas YARA no compilan\n{error}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    println!(
        "Reglas: {}  Archivos: {}  Compilacion: {:.1} s",
        engine.rule_count(),
        sources.len(),
        started.elapsed().as_secs_f64()
    );

    if options.wait {
        // The sources are no longer needed; only the compiled rules stay in
        // memory, as they would in the service.
        drop(sources);
        println!("Reglas cargadas. Pulsa Intro para salir.");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }

    ExitCode::SUCCESS
}
