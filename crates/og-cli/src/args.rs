use std::ffi::OsString;
use std::path::PathBuf;

pub const USAGE: &str = "\
Uso:
  og-cli scan <RUTA> --rules <RUTA> [opciones]

Analiza un archivo, o todos los archivos de una carpeta y sus subcarpetas.
No sigue enlaces simbolicos ni uniones.

Opciones:
  --rules <RUTA>       Archivo de reglas YARA, o carpeta con archivos .yar/.yara
  --hashes <ARCHIVO>   Lista de malware conocido: una linea por hash, con el
                       formato <sha256> <nombre de la amenaza>
  --max-size-mb <N>    No analizar archivos de mas de N MB (por defecto 100)
  --quiet              No mostrar los archivos omitidos
  --help               Mostrar esta ayuda
  --version            Mostrar la version

Codigos de salida:
  0  No se encontraron amenazas en los archivos analizados
  1  Se encontraron amenazas
  2  El analisis no pudo ejecutarse";

const DEFAULT_MAX_SIZE_MB: u64 = 100;

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Scan(ScanOptions),
}

#[derive(Debug, PartialEq, Eq)]
pub struct ScanOptions {
    pub target: PathBuf,
    pub rules: PathBuf,
    pub hashes: Option<PathBuf>,
    /// Size limit per file, in bytes.
    pub max_size: u64,
    pub quiet: bool,
}

/// Parses the arguments after the program name. The error is a message for
/// the user.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();

    let Some(command) = args.next() else {
        return Err("falta el comando".to_owned());
    };
    match command.to_str() {
        Some("--help" | "-h") => return Ok(Command::Help),
        Some("--version" | "-V") => return Ok(Command::Version),
        Some("scan") => {}
        _ => return Err(format!("comando desconocido: {}", command.display())),
    }

    let mut target = None;
    let mut rules = None;
    let mut hashes = None;
    let mut max_size_mb = DEFAULT_MAX_SIZE_MB;
    let mut quiet = false;

    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help" | "-h") => return Ok(Command::Help),
            Some("--rules") => rules = Some(PathBuf::from(value(&mut args, "--rules")?)),
            Some("--hashes") => hashes = Some(PathBuf::from(value(&mut args, "--hashes")?)),
            Some("--max-size-mb") => {
                max_size_mb = value(&mut args, "--max-size-mb")?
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
        quiet,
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
                quiet: true,
            })
        );
    }

    #[test]
    fn help_and_version_are_recognized() {
        assert_eq!(parse_str(&["--help"]), Ok(Command::Help));
        assert_eq!(parse_str(&["scan", "--help"]), Ok(Command::Help));
        assert_eq!(parse_str(&["--version"]), Ok(Command::Version));
    }

    #[test]
    fn invalid_command_lines_are_rejected() {
        let invalid: [&[&str]; 9] = [
            &[],
            &["delete"],
            &["scan"],
            &["scan", "target"],
            &["scan", "--rules", "rules"],
            &["scan", "target", "--rules"],
            &["scan", "target", "other", "--rules", "rules"],
            &["scan", "target", "--rules", "rules", "--max-size-mb", "0"],
            &["scan", "target", "--rules", "rules", "--unknown"],
        ];

        for args in invalid {
            assert!(parse_str(args).is_err(), "should be rejected: {args:?}");
        }
    }
}
