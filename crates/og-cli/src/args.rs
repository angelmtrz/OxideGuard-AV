use std::ffi::OsString;
use std::path::PathBuf;

pub const USAGE: &str = "\
Uso:
  og-cli scan <RUTA> --rules <RUTA> [opciones]
  og-cli check-rules --rules <RUTA> [--wait]

scan: analiza un archivo, o todos los archivos de una carpeta y sus
subcarpetas. No sigue enlaces simbolicos ni uniones.

  --rules <RUTA>       Archivo de reglas YARA, o carpeta con archivos .yar/.yara
  --hashes <ARCHIVO>   Lista de malware conocido: una linea por hash, con el
                       formato <sha256> <nombre de la amenaza>
  --max-size-mb <N>    No analizar archivos de mas de N MB (por defecto 100)
  --cache <ARCHIVO>    Recordar en este archivo los archivos limpios, para no
                       volver a analizarlos mientras no cambien ni cambien las
                       reglas. Se crea si no existe.
  --quiet              No mostrar los archivos omitidos

check-rules: comprueba que las reglas compilan y muestra cuantas son.

  --rules <RUTA>       Archivo de reglas YARA, o carpeta con archivos .yar/.yara
  --wait               Mantener las reglas cargadas hasta pulsar Intro, para
                       medir la memoria que ocupan

Opciones generales:
  --help               Mostrar esta ayuda
  --version            Mostrar la version

Codigos de salida:
  0  scan: sin amenazas en los archivos analizados; check-rules: reglas validas
  1  scan: se encontraron amenazas
  2  La operacion no pudo ejecutarse";

const DEFAULT_MAX_SIZE_MB: u64 = 100;

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Scan(ScanOptions),
    CheckRules(CheckRulesOptions),
}

#[derive(Debug, PartialEq, Eq)]
pub struct ScanOptions {
    pub target: PathBuf,
    pub rules: PathBuf,
    pub hashes: Option<PathBuf>,
    /// Size limit per file, in bytes.
    pub max_size: u64,
    /// Clean-file cache database, if one is wanted.
    pub cache: Option<PathBuf>,
    pub quiet: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CheckRulesOptions {
    pub rules: PathBuf,
    /// Keep the rules loaded until a line arrives on standard input.
    pub wait: bool,
}

/// Parses the arguments after the program name. The error is a message for
/// the user.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();

    let Some(command) = args.next() else {
        return Err("falta el comando".to_owned());
    };
    match command.to_str() {
        Some("--help" | "-h") => Ok(Command::Help),
        Some("--version" | "-V") => Ok(Command::Version),
        Some("scan") => parse_scan(&mut args),
        Some("check-rules") => parse_check_rules(&mut args),
        _ => Err(format!("comando desconocido: {}", command.display())),
    }
}

fn parse_scan(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut target = None;
    let mut rules = None;
    let mut hashes = None;
    let mut max_size_mb = DEFAULT_MAX_SIZE_MB;
    let mut cache = None;
    let mut quiet = false;

    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help" | "-h") => return Ok(Command::Help),
            Some("--rules") => rules = Some(PathBuf::from(value(args, "--rules")?)),
            Some("--hashes") => hashes = Some(PathBuf::from(value(args, "--hashes")?)),
            Some("--cache") => cache = Some(PathBuf::from(value(args, "--cache")?)),
            Some("--max-size-mb") => {
                max_size_mb = value(args, "--max-size-mb")?
                    .to_str()
                    .and_then(|text| text.parse().ok())
                    .filter(|megabytes| *megabytes > 0)
                    .ok_or("--max-size-mb necesita un numero entero mayor que 0")?;
            }
            Some("--quiet") => quiet = true,
            Some(option) if option.starts_with('-') => {
                return Err(format!("opcion desconocida: {option}"));
            }
            _ if target.is_none() => target = Some(PathBuf::from(arg)),
            _ => return Err("solo se admite una ruta para analizar".to_owned()),
        }
    }

    Ok(Command::Scan(ScanOptions {
        target: target.ok_or("falta la ruta que se quiere analizar")?,
        rules: rules.ok_or("falta --rules con las reglas YARA")?,
        hashes,
        max_size: max_size_mb.saturating_mul(1024 * 1024),
        cache,
        quiet,
    }))
}

fn parse_check_rules(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut rules = None;
    let mut wait = false;

    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help" | "-h") => return Ok(Command::Help),
            Some("--rules") => rules = Some(PathBuf::from(value(args, "--rules")?)),
            Some("--wait") => wait = true,
            _ => return Err(format!("opcion desconocida: {}", arg.display())),
        }
    }

    Ok(Command::CheckRules(CheckRulesOptions {
        rules: rules.ok_or("falta --rules con las reglas YARA")?,
        wait,
    }))
}

fn value(args: &mut impl Iterator<Item = OsString>, option: &str) -> Result<OsString, String> {
    args.next()
        .ok_or_else(|| format!("{option} necesita un valor"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_str(args: &[&str]) -> Result<Command, String> {
        parse(args.iter().map(OsString::from))
    }

    #[test]
    fn scan_with_only_the_required_arguments_uses_the_defaults() {
        let command = parse_str(&["scan", "C:\\data", "--rules", "rules"]).unwrap();

        assert_eq!(
            command,
            Command::Scan(ScanOptions {
                target: PathBuf::from("C:\\data"),
                rules: PathBuf::from("rules"),
                hashes: None,
                max_size: 100 * 1024 * 1024,
                cache: None,
                quiet: false,
            })
        );
    }

    #[test]
    fn scan_accepts_every_option_in_any_order() {
        let command = parse_str(&[
            "scan",
            "--quiet",
            "--max-size-mb",
            "5",
            "--hashes",
            "hashes.txt",
            "--cache",
            "cache.db",
            "--rules",
            "rules",
            "target",
        ])
        .unwrap();

        assert_eq!(
            command,
            Command::Scan(ScanOptions {
                target: PathBuf::from("target"),
                rules: PathBuf::from("rules"),
                hashes: Some(PathBuf::from("hashes.txt")),
                max_size: 5 * 1024 * 1024,
                cache: Some(PathBuf::from("cache.db")),
                quiet: true,
            })
        );
    }

    #[test]
    fn check_rules_is_parsed_with_and_without_wait() {
        assert_eq!(
            parse_str(&["check-rules", "--rules", "rules"]),
            Ok(Command::CheckRules(CheckRulesOptions {
                rules: PathBuf::from("rules"),
                wait: false,
            }))
        );
        assert_eq!(
            parse_str(&["check-rules", "--wait", "--rules", "rules"]),
            Ok(Command::CheckRules(CheckRulesOptions {
                rules: PathBuf::from("rules"),
                wait: true,
            }))
        );
    }

    #[test]
    fn help_and_version_are_recognized() {
        assert_eq!(parse_str(&["--help"]), Ok(Command::Help));
        assert_eq!(parse_str(&["scan", "--help"]), Ok(Command::Help));
        assert_eq!(parse_str(&["check-rules", "--help"]), Ok(Command::Help));
        assert_eq!(parse_str(&["--version"]), Ok(Command::Version));
    }

    #[test]
    fn invalid_command_lines_are_rejected() {
        let invalid: [&[&str]; 12] = [
            &[],
            &["delete"],
            &["scan"],
            &["scan", "target"],
            &["scan", "--rules", "rules"],
            &["scan", "target", "--rules"],
            &["scan", "target", "other", "--rules", "rules"],
            &["scan", "target", "--rules", "rules", "--max-size-mb", "0"],
            &["scan", "target", "--rules", "rules", "--unknown"],
            &["check-rules"],
            &["check-rules", "--rules"],
            &["check-rules", "--rules", "rules", "extra"],
        ];

        for args in invalid {
            assert!(parse_str(args).is_err(), "should be rejected: {args:?}");
        }
    }
}
