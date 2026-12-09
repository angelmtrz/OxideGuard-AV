use std::collections::HashMap;
use std::ffi::OsString;
use std::path::PathBuf;

use og_domain::{
    EventFilter, EventKind, ExclusionId, ExclusionKind, QuarantineId, ScanKind, Severity, Timestamp,
};

pub const USAGE: &str = "\
Uso:
  og-cli scan <RUTA> (--rules <RUTA> | --data-dir <CARPETA>) [opciones]
  og-cli check-rules --rules <RUTA> [--wait]
  og-cli exclusions list --data-dir <CARPETA>
  og-cli exclusions add <TIPO> <VALOR> --data-dir <CARPETA> [--note <TEXTO>]
  og-cli exclusions remove <ID> --data-dir <CARPETA>
  og-cli events --data-dir <CARPETA> [filtros] [--csv <ARCHIVO>]
  og-cli quarantine list --data-dir <CARPETA>
  og-cli quarantine delete <ID> --data-dir <CARPETA>
  og-cli quarantine restore <ID> --data-dir <CARPETA> [--to <RUTA>] [--exclude-hash]
  og-cli update --package <ARCHIVO> --data-dir <CARPETA>
  og-cli signatures --data-dir <CARPETA>
  og-cli settings update-url (<URL> | --clear) --data-dir <CARPETA>
  og-cli service status | update [--pipe <NOMBRE>]
  og-cli service scan quick | full | custom <RUTA>...
  og-cli service scan pause | resume | cancel | status
  og-cli service exclusions add <TIPO> <VALOR> [--note <TEXTO>]
  og-cli service exclusions remove <ID>
  og-cli service quarantine delete <ID>

scan: analiza un archivo, o todos los archivos de una carpeta y sus
subcarpetas. No sigue enlaces simbolicos ni uniones.

  --rules <RUTA>       Archivo de reglas YARA, o carpeta con archivos .yar/.yara.
                       Sin esta opcion se usan las firmas instaladas en
                       --data-dir
  --hashes <ARCHIVO>   Lista de malware conocido: una linea por hash, con el
                       formato <sha256> <nombre de la amenaza>
  --max-size-mb <N>    No analizar archivos de mas de N MB (por defecto 100)
  --cache <ARCHIVO>    Recordar en este archivo los archivos limpios, para no
                       volver a analizarlos mientras no cambien ni cambien las
                       reglas. Se crea si no existe.
  --data-dir <CARPETA> Carpeta de datos (state.db y cuarentena). Con ella se
                       aplican las exclusiones y las detecciones quedan en el
                       historial.
  --quarantine         Mover a cuarentena cada amenaza encontrada. Requiere
                       --data-dir. Nunca se aisla nada de la carpeta Windows.
  --quiet              No mostrar los archivos omitidos ni excluidos

check-rules: comprueba que las reglas compilan y muestra cuantas son.

  --rules <RUTA>       Archivo de reglas YARA, o carpeta con archivos .yar/.yara
  --wait               Mantener las reglas cargadas hasta pulsar Intro, para
                       medir la memoria que ocupan

exclusions: lista, anade o quita exclusiones. TIPO es path (archivo o
carpeta, ruta absoluta), extension, process (ruta absoluta de un .exe) o
hash (SHA-256). Se rechazan las demasiado amplias, como C:\\ o exe.

events: muestra el historial, del mas reciente al mas antiguo.

  --from <FECHA>       Desde esta fecha, incluida (AAAA-MM-DD o
                       AAAA-MM-DDTHH:MM:SSZ, en UTC)
  --until <FECHA>      Hasta esta fecha, sin incluirla
  --kind <TIPO>        detection, scan, update, config, license o error
  --severity <NIVEL>   info, warning o high
  --limit <N>          Mostrar como mucho N eventos (por defecto 50)
  --csv <ARCHIVO>      Exportar todos los eventos del filtro a CSV en lugar
                       de mostrarlos

quarantine: lista los archivos en cuarentena, elimina uno definitivamente o
lo restaura. Restaurar requiere una consola de administrador; el archivo
vuelve a su ruta original, o a --to, que no debe existir. Se rechaza una
ruta que atraviese enlaces o uniones. Con --exclude-hash se excluye ademas
su hash, para que no se vuelva a detectar.

update: instala un paquete de firmas firmado. Solo se acepta una version
superior a la instalada; si algo falla, sigue en uso la anterior.

signatures: muestra la version de firmas en uso.

settings update-url: direccion del indice de actualizaciones de firmas. Solo
se admite https://. Sin ella, el servicio no busca firmas nuevas.

service: envia la peticion al servicio en marcha por su canal, despues de
comprobar que el canal lo sirve og-service.exe de esta misma carpeta. Las
operaciones que cambian la proteccion (exclusiones, eliminar de cuarentena)
requieren una consola de administrador; la interfaz lo ejecuta elevado.

Opciones generales:
  --help               Mostrar esta ayuda
  --version            Mostrar la version

Codigos de salida:
  0  scan: sin amenazas en los archivos analizados; otros comandos: correcto
  1  scan: se encontraron amenazas
  2  La operacion no pudo ejecutarse
  3  service: la operacion requiere una consola de administrador
  4  quarantine restore: el destino ya existe o su carpeta no existe
  5  quarantine restore: la copia en cuarentena esta danada";

const DEFAULT_MAX_SIZE_MB: u64 = 100;
const DEFAULT_EVENT_LIMIT: u32 = 50;

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Scan(ScanOptions),
    CheckRules(CheckRulesOptions),
    Exclusions(PathBuf, ExclusionCommand),
    Events(EventsOptions),
    Quarantine(PathBuf, QuarantineCommand),
    Update {
        data_dir: PathBuf,
        package: PathBuf,
    },
    Signatures(PathBuf),
    Service {
        /// Pipe name; the service's own unless a test gives another.
        pipe: String,
        command: ServiceCommand,
    },
    SetUpdateUrl {
        data_dir: PathBuf,
        /// `None` clears it.
        url: Option<String>,
    },
}

/// Requests sent to the running service through its pipe. The interface
/// runs these elevated, through UAC, for the operations that need it
/// (HU-18).
#[derive(Debug, PartialEq, Eq)]
pub enum ServiceCommand {
    Status,
    CheckForUpdates,
    AddExclusion {
        kind: ExclusionKind,
        value: String,
        note: Option<String>,
    },
    RemoveExclusion(ExclusionId),
    DeleteQuarantined(QuarantineId),
    StartScan {
        kind: ScanKind,
        paths: Vec<String>,
    },
    /// `pause`, `resume` or `cancel`.
    ControlScan(String),
    ScanProgress,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ScanOptions {
    pub target: PathBuf,
    /// Rule files. `None` means the signatures installed in `data_dir`.
    pub rules: Option<PathBuf>,
    pub hashes: Option<PathBuf>,
    /// Size limit per file, in bytes.
    pub max_size: u64,
    /// Clean-file cache database, if one is wanted.
    pub cache: Option<PathBuf>,
    /// Folder with `state.db` and the quarantine vault.
    pub data_dir: Option<PathBuf>,
    pub quarantine: bool,
    pub quiet: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CheckRulesOptions {
    pub rules: PathBuf,
    /// Keep the rules loaded until a line arrives on standard input.
    pub wait: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ExclusionCommand {
    List,
    Add {
        kind: ExclusionKind,
        value: String,
        note: Option<String>,
    },
    Remove(ExclusionId),
}

#[derive(Debug, PartialEq, Eq)]
pub struct EventsOptions {
    pub data_dir: PathBuf,
    pub filter: EventFilter,
    pub limit: u32,
    pub csv: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum QuarantineCommand {
    List,
    Delete(QuarantineId),
    Restore {
        id: QuarantineId,
        to: Option<PathBuf>,
        exclude_hash: bool,
    },
}

/// Parses the arguments after the program name. The error is a message for
/// the user.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();

    let Some(command) = args.next() else {
        return Err("falta el comando".to_owned());
    };
    let command = match command.to_str() {
        Some("--help" | "-h") => return Ok(Command::Help),
        Some("--version" | "-V") => return Ok(Command::Version),
        Some(
            name @ ("scan" | "check-rules" | "exclusions" | "events" | "quarantine" | "update"
            | "signatures" | "service" | "settings"),
        ) => name,
        _ => return Err(format!("comando desconocido: {}", command.display())),
    };

    let Some(parsed) = Parsed::new(args, command)? else {
        return Ok(Command::Help);
    };
    match command {
        "scan" => parse_scan(parsed),
        "check-rules" => parse_check_rules(parsed),
        "exclusions" => parse_exclusions(parsed),
        "events" => parse_events(parsed),
        "update" => parse_update(parsed),
        "signatures" => parse_signatures(parsed),
        "service" => parse_service(parsed),
        "settings" => parse_settings(parsed),
        _ => parse_quarantine(parsed),
    }
}

/// The options and positional arguments of one command.
struct Parsed {
    positional: Vec<String>,
    values: HashMap<&'static str, OsString>,
    flags: Vec<&'static str>,
    /// Positional arguments that are paths, kept as given.
    raw_positional: Vec<OsString>,
}

impl Parsed {
    /// Returns `None` if help was asked for.
    fn new(
        mut args: impl Iterator<Item = OsString>,
        command: &str,
    ) -> Result<Option<Self>, String> {
        let (with_value, flags): (&[&'static str], &[&'static str]) = match command {
            "scan" => (
                &[
                    "--rules",
                    "--hashes",
                    "--cache",
                    "--max-size-mb",
                    "--data-dir",
                ],
                &["--quiet", "--quarantine"],
            ),
            "check-rules" => (&["--rules"], &["--wait"]),
            "exclusions" => (&["--data-dir", "--note"], &[]),
            "events" => (
                &[
                    "--data-dir",
                    "--from",
                    "--until",
                    "--kind",
                    "--severity",
                    "--limit",
                    "--csv",
                ],
                &[],
            ),
            "quarantine" => (&["--data-dir", "--to"], &["--exclude-hash"]),
            "service" => (&["--pipe", "--note"], &[]),
            "settings" => (&["--data-dir"], &["--clear"]),
            "update" => (&["--data-dir", "--package"], &[]),
            _ => (&["--data-dir"], &[]),
        };

        let mut parsed = Parsed {
            positional: Vec::new(),
            values: HashMap::new(),
            flags: Vec::new(),
            raw_positional: Vec::new(),
        };
        while let Some(arg) = args.next() {
            let text = arg.to_str().unwrap_or_default();
            if matches!(text, "--help" | "-h") {
                return Ok(None);
            }
            if let Some(option) = with_value.iter().find(|option| **option == text) {
                let value = args
                    .next()
                    .ok_or_else(|| format!("{option} necesita un valor"))?;
                parsed.values.insert(option, value);
            } else if let Some(flag) = flags.iter().find(|flag| **flag == text) {
                parsed.flags.push(flag);
            } else if text.starts_with("--") {
                return Err(format!("opcion desconocida: {text}"));
            } else {
                parsed.positional.push(arg.to_string_lossy().into_owned());
                parsed.raw_positional.push(arg);
            }
        }
        Ok(Some(parsed))
    }

    fn path(&self, option: &str) -> Option<PathBuf> {
        self.values.get(option).map(PathBuf::from)
    }

    fn text(&self, option: &str) -> Option<String> {
        self.values
            .get(option)
            .map(|value| value.to_string_lossy().into_owned())
    }

    fn flag(&self, flag: &str) -> bool {
        self.flags.contains(&flag)
    }

    fn data_dir(&self) -> Result<PathBuf, String> {
        self.path("--data-dir")
            .ok_or_else(|| "falta --data-dir con la carpeta de datos".to_owned())
    }

    /// Fails if there are more positional arguments than `expected`.
    fn at_most(&self, expected: usize) -> Result<(), String> {
        match self.positional.get(expected) {
            Some(extra) => Err(format!("argumento de mas: {extra}")),
            None => Ok(()),
        }
    }
}

fn parse_scan(parsed: Parsed) -> Result<Command, String> {
    parsed
        .at_most(1)
        .map_err(|_| "solo se admite una ruta para analizar".to_owned())?;

    let max_size_mb = match parsed.text("--max-size-mb") {
        None => DEFAULT_MAX_SIZE_MB,
        Some(text) => text
            .parse()
            .ok()
            .filter(|megabytes| *megabytes > 0)
            .ok_or("--max-size-mb necesita un numero entero mayor que 0")?,
    };
    let data_dir = parsed.path("--data-dir");
    let quarantine = parsed.flag("--quarantine");
    if quarantine && data_dir.is_none() {
        return Err("--quarantine necesita --data-dir".to_owned());
    }
    let rules = parsed.path("--rules");
    if rules.is_none() && data_dir.is_none() {
        return Err("falta --rules con las reglas YARA, o --data-dir con firmas instaladas".into());
    }
    let hashes = parsed.path("--hashes");
    if rules.is_none() && hashes.is_some() {
        return Err("--hashes solo se admite con --rules".to_owned());
    }

    Ok(Command::Scan(ScanOptions {
        target: parsed
            .raw_positional
            .first()
            .map(PathBuf::from)
            .ok_or("falta la ruta que se quiere analizar")?,
        rules,
        hashes,
        max_size: max_size_mb.saturating_mul(1024 * 1024),
        cache: parsed.path("--cache"),
        data_dir,
        quarantine,
        quiet: parsed.flag("--quiet"),
    }))
}

fn parse_check_rules(parsed: Parsed) -> Result<Command, String> {
    parsed.at_most(0)?;
    Ok(Command::CheckRules(CheckRulesOptions {
        rules: parsed
            .path("--rules")
            .ok_or("falta --rules con las reglas YARA")?,
        wait: parsed.flag("--wait"),
    }))
}

fn parse_exclusions(parsed: Parsed) -> Result<Command, String> {
    let data_dir = parsed.data_dir()?;
    let positional: Vec<&str> = parsed.positional.iter().map(String::as_str).collect();
    let command = match positional.as_slice() {
        ["list"] => ExclusionCommand::List,
        ["add", kind, value] => ExclusionCommand::Add {
            kind: ExclusionKind::parse(kind).ok_or_else(|| {
                format!("tipo de exclusion desconocido: {kind} (path, extension, process o hash)")
            })?,
            value: (*value).to_owned(),
            note: parsed.text("--note"),
        },
        ["remove", id] => ExclusionCommand::Remove(ExclusionId(parse_id(id)?)),
        _ => return Err("uso: exclusions list | add <TIPO> <VALOR> | remove <ID>".to_owned()),
    };
    if parsed.values.contains_key("--note") && !matches!(command, ExclusionCommand::Add { .. }) {
        return Err("--note solo se admite con add".to_owned());
    }
    Ok(Command::Exclusions(data_dir, command))
}

fn parse_events(parsed: Parsed) -> Result<Command, String> {
    parsed.at_most(0)?;
    let date = |option: &str| -> Result<Option<Timestamp>, String> {
        parsed
            .text(option)
            .map(|text| {
                Timestamp::parse(&text).ok_or_else(|| {
                    format!("{option}: fecha no valida: {text} (AAAA-MM-DD o AAAA-MM-DDTHH:MM:SSZ)")
                })
            })
            .transpose()
    };

    let filter = EventFilter {
        from: date("--from")?,
        until: date("--until")?,
        kind: parsed
            .text("--kind")
            .map(|kind| {
                EventKind::parse(&kind).ok_or_else(|| format!("tipo de evento desconocido: {kind}"))
            })
            .transpose()?,
        severity: parsed
            .text("--severity")
            .map(|severity| {
                Severity::parse(&severity)
                    .ok_or_else(|| format!("gravedad desconocida: {severity}"))
            })
            .transpose()?,
    };
    let limit = match parsed.text("--limit") {
        None => DEFAULT_EVENT_LIMIT,
        Some(text) => text
            .parse()
            .ok()
            .filter(|limit| *limit > 0)
            .ok_or("--limit necesita un numero entero mayor que 0")?,
    };

    Ok(Command::Events(EventsOptions {
        data_dir: parsed.data_dir()?,
        filter,
        limit,
        csv: parsed.path("--csv"),
    }))
}

fn parse_quarantine(parsed: Parsed) -> Result<Command, String> {
    let data_dir = parsed.data_dir()?;
    let positional: Vec<&str> = parsed.positional.iter().map(String::as_str).collect();
    let command = match positional.as_slice() {
        ["list"] => QuarantineCommand::List,
        ["delete", id] => QuarantineCommand::Delete(QuarantineId(parse_id(id)?)),
        ["restore", id] => QuarantineCommand::Restore {
            id: QuarantineId(parse_id(id)?),
            to: parsed.path("--to"),
            exclude_hash: parsed.flag("--exclude-hash"),
        },
        _ => return Err("uso: quarantine list | delete <ID> | restore <ID>".to_owned()),
    };
    let restore_options = parsed.values.contains_key("--to") || parsed.flag("--exclude-hash");
    if restore_options && !matches!(command, QuarantineCommand::Restore { .. }) {
        return Err("--to y --exclude-hash solo se admiten con restore".to_owned());
    }
    Ok(Command::Quarantine(data_dir, command))
}

fn parse_update(parsed: Parsed) -> Result<Command, String> {
    parsed.at_most(0)?;
    Ok(Command::Update {
        data_dir: parsed.data_dir()?,
        package: parsed
            .path("--package")
            .ok_or("falta --package con el paquete de firmas")?,
    })
}

fn parse_service(parsed: Parsed) -> Result<Command, String> {
    let positional: Vec<&str> = parsed.positional.iter().map(String::as_str).collect();
    let command = match positional.as_slice() {
        ["status"] => ServiceCommand::Status,
        ["update"] => ServiceCommand::CheckForUpdates,
        ["exclusions", "add", kind, value] => ServiceCommand::AddExclusion {
            kind: ExclusionKind::parse(kind)
                .ok_or_else(|| format!("tipo de exclusion desconocido: {kind}"))?,
            value: (*value).to_owned(),
            note: parsed.text("--note"),
        },
        ["exclusions", "remove", id] => ServiceCommand::RemoveExclusion(ExclusionId(parse_id(id)?)),
        ["quarantine", "delete", id] => {
            ServiceCommand::DeleteQuarantined(QuarantineId(parse_id(id)?))
        }
        ["scan", "quick"] => ServiceCommand::StartScan {
            kind: ScanKind::Quick,
            paths: Vec::new(),
        },
        ["scan", "full"] => ServiceCommand::StartScan {
            kind: ScanKind::Full,
            paths: Vec::new(),
        },
        ["scan", "custom", paths @ ..] if !paths.is_empty() => ServiceCommand::StartScan {
            kind: ScanKind::Custom,
            paths: paths.iter().map(|path| (*path).to_owned()).collect(),
        },
        ["scan", action @ ("pause" | "resume" | "cancel")] => {
            ServiceCommand::ControlScan((*action).to_owned())
        }
        ["scan", "status"] => ServiceCommand::ScanProgress,
        _ => {
            return Err(
                "uso: service status | update | exclusions add <TIPO> <VALOR> | \
                        exclusions remove <ID> | quarantine delete <ID>"
                    .to_owned(),
            );
        }
    };
    if parsed.values.contains_key("--note")
        && !matches!(command, ServiceCommand::AddExclusion { .. })
    {
        return Err("--note solo se admite con exclusions add".to_owned());
    }
    Ok(Command::Service {
        pipe: parsed
            .text("--pipe")
            .unwrap_or_else(|| og_proto::PIPE_NAME.to_owned()),
        command,
    })
}

fn parse_settings(parsed: Parsed) -> Result<Command, String> {
    let positional: Vec<&str> = parsed.positional.iter().map(String::as_str).collect();
    let url = match (positional.as_slice(), parsed.flag("--clear")) {
        (["update-url", url], false) => Some((*url).to_owned()),
        (["update-url"], true) => None,
        _ => {
            return Err(
                "uso: settings update-url (<URL> | --clear) --data-dir <CARPETA>".to_owned(),
            );
        }
    };
    Ok(Command::SetUpdateUrl {
        data_dir: parsed.data_dir()?,
        url,
    })
}

fn parse_signatures(parsed: Parsed) -> Result<Command, String> {
    parsed.at_most(0)?;
    Ok(Command::Signatures(parsed.data_dir()?))
}

fn parse_id(text: &str) -> Result<i64, String> {
    text.parse()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(|| format!("identificador no valido: {text}"))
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
                rules: Some(PathBuf::from("rules")),
                hashes: None,
                max_size: 100 * 1024 * 1024,
                cache: None,
                data_dir: None,
                quarantine: false,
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
            "--quarantine",
            "--cache",
            "cache.db",
            "--data-dir",
            "data",
            "--rules",
            "rules",
            "target",
        ])
        .unwrap();

        assert_eq!(
            command,
            Command::Scan(ScanOptions {
                target: PathBuf::from("target"),
                rules: Some(PathBuf::from("rules")),
                hashes: Some(PathBuf::from("hashes.txt")),
                max_size: 5 * 1024 * 1024,
                cache: Some(PathBuf::from("cache.db")),
                data_dir: Some(PathBuf::from("data")),
                quarantine: true,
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
    fn exclusion_commands_are_parsed() {
        let data = PathBuf::from("data");
        assert_eq!(
            parse_str(&["exclusions", "list", "--data-dir", "data"]),
            Ok(Command::Exclusions(data.clone(), ExclusionCommand::List))
        );
        assert_eq!(
            parse_str(&[
                "exclusions",
                "add",
                "path",
                r"C:\build",
                "--note",
                "compilacion",
                "--data-dir",
                "data"
            ]),
            Ok(Command::Exclusions(
                data.clone(),
                ExclusionCommand::Add {
                    kind: ExclusionKind::Path,
                    value: r"C:\build".to_owned(),
                    note: Some("compilacion".to_owned()),
                }
            ))
        );
        assert_eq!(
            parse_str(&["exclusions", "remove", "3", "--data-dir", "data"]),
            Ok(Command::Exclusions(
                data,
                ExclusionCommand::Remove(ExclusionId(3))
            ))
        );
    }

    #[test]
    fn events_are_parsed_with_their_filters() {
        let command = parse_str(&[
            "events",
            "--data-dir",
            "data",
            "--from",
            "2026-11-01",
            "--until",
            "2026-11-13T10:00:00Z",
            "--kind",
            "detection",
            "--severity",
            "high",
            "--limit",
            "10",
            "--csv",
            "out.csv",
        ])
        .unwrap();

        assert_eq!(
            command,
            Command::Events(EventsOptions {
                data_dir: PathBuf::from("data"),
                filter: EventFilter {
                    from: Timestamp::parse("2026-11-01"),
                    until: Timestamp::parse("2026-11-13T10:00:00Z"),
                    kind: Some(EventKind::Detection),
                    severity: Some(Severity::High),
                },
                limit: 10,
                csv: Some(PathBuf::from("out.csv")),
            })
        );
    }

    #[test]
    fn quarantine_commands_are_parsed() {
        assert_eq!(
            parse_str(&["quarantine", "list", "--data-dir", "data"]),
            Ok(Command::Quarantine(
                PathBuf::from("data"),
                QuarantineCommand::List
            ))
        );
        assert_eq!(
            parse_str(&["quarantine", "delete", "7", "--data-dir", "data"]),
            Ok(Command::Quarantine(
                PathBuf::from("data"),
                QuarantineCommand::Delete(QuarantineId(7))
            ))
        );
    }

    #[test]
    fn service_scan_commands_are_parsed() {
        let service = |args: &[&str]| match parse_str(args) {
            Ok(Command::Service { command, .. }) => Ok(command),
            Ok(other) => panic!("{other:?}"),
            Err(error) => Err(error),
        };

        assert_eq!(
            service(&["service", "scan", "quick"]),
            Ok(ServiceCommand::StartScan {
                kind: ScanKind::Quick,
                paths: Vec::new(),
            })
        );
        assert_eq!(
            service(&["service", "scan", "custom", r"C:\a", r"D:\b"]),
            Ok(ServiceCommand::StartScan {
                kind: ScanKind::Custom,
                paths: vec![r"C:\a".to_owned(), r"D:\b".to_owned()],
            })
        );
        assert_eq!(
            service(&["service", "scan", "pause"]),
            Ok(ServiceCommand::ControlScan("pause".to_owned()))
        );
        assert_eq!(
            service(&["service", "scan", "status"]),
            Ok(ServiceCommand::ScanProgress)
        );
        assert!(service(&["service", "scan", "custom"]).is_err());
        assert!(service(&["service", "scan", "deep"]).is_err());
    }

    #[test]
    fn restore_update_and_signatures_are_parsed() {
        let data = PathBuf::from("data");
        assert_eq!(
            parse_str(&[
                "quarantine",
                "restore",
                "3",
                "--to",
                r"D:\recuperado.exe",
                "--exclude-hash",
                "--data-dir",
                "data"
            ]),
            Ok(Command::Quarantine(
                data.clone(),
                QuarantineCommand::Restore {
                    id: QuarantineId(3),
                    to: Some(PathBuf::from(r"D:\recuperado.exe")),
                    exclude_hash: true,
                }
            ))
        );
        assert_eq!(
            parse_str(&["update", "--package", "p.ogsig", "--data-dir", "data"]),
            Ok(Command::Update {
                data_dir: data.clone(),
                package: PathBuf::from("p.ogsig"),
            })
        );
        assert_eq!(
            parse_str(&["signatures", "--data-dir", "data"]),
            Ok(Command::Signatures(data))
        );
    }

    #[test]
    fn scan_without_rules_uses_the_installed_signatures() {
        let command = parse_str(&["scan", "target", "--data-dir", "data"]).unwrap();

        assert!(matches!(
            command,
            Command::Scan(ScanOptions {
                rules: None,
                data_dir: Some(_),
                ..
            })
        ));
    }

    #[test]
    fn help_and_version_are_recognized() {
        assert_eq!(parse_str(&["--help"]), Ok(Command::Help));
        assert_eq!(parse_str(&["scan", "--help"]), Ok(Command::Help));
        assert_eq!(parse_str(&["check-rules", "--help"]), Ok(Command::Help));
        assert_eq!(parse_str(&["events", "--help"]), Ok(Command::Help));
        assert_eq!(parse_str(&["--version"]), Ok(Command::Version));
    }

    #[test]
    fn invalid_command_lines_are_rejected() {
        let invalid: [&[&str]; 30] = [
            &[],
            &["delete"],
            &["scan"],
            &["scan", "target"],
            &["scan", "--rules", "rules"],
            &["scan", "target", "--rules"],
            &["scan", "target", "other", "--rules", "rules"],
            &["scan", "target", "--rules", "rules", "--max-size-mb", "0"],
            &["scan", "target", "--rules", "rules", "--unknown"],
            &["scan", "target", "--rules", "rules", "--quarantine"],
            &["check-rules"],
            &["check-rules", "--rules"],
            &["check-rules", "--rules", "rules", "extra"],
            &["exclusions", "list"],
            &["exclusions", "--data-dir", "d"],
            &["exclusions", "add", "path", "--data-dir", "d"],
            &["exclusions", "add", "folder", "x", "--data-dir", "d"],
            &["exclusions", "remove", "abc", "--data-dir", "d"],
            &["exclusions", "list", "--note", "x", "--data-dir", "d"],
            &["events"],
            &["events", "--data-dir", "d", "--from", "yesterday"],
            &["events", "--data-dir", "d", "--kind", "virus"],
            &["events", "--data-dir", "d", "--limit", "0"],
            &["quarantine", "delete", "0", "--data-dir", "d"],
            &["quarantine", "restore", "--data-dir", "d"],
            &["quarantine", "list", "--to", "x", "--data-dir", "d"],
            &[
                "quarantine",
                "delete",
                "1",
                "--exclude-hash",
                "--data-dir",
                "d",
            ],
            &["scan", "target", "--data-dir", "d", "--hashes", "h.txt"],
            &["update", "--data-dir", "d"],
            &["update", "--package", "p", "extra", "--data-dir", "d"],
        ];

        for args in invalid {
            assert!(parse_str(args).is_err(), "should be rejected: {args:?}");
        }
    }
}
