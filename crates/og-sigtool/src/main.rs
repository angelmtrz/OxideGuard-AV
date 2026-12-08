//! Builds, signs and checks OxideGuard signature packages (HU-13).
//!
//! This tool is for whoever publishes signatures. The private key it signs
//! with belongs on an offline machine: anyone who has it can make every
//! OxideGuard installation accept any rules.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use og_domain::Timestamp;
use og_infra_fs::{MemoryHashBlocklist, RuleSource, load_rule_sources};
use og_infra_yara::{RuleAttribution, YaraEngine};
use og_signatures::{
    MAX_VERSION, PartData, PartKind, SigningKey, TrustedKey, build_package, trusted_keys,
    verify_package,
};

const USAGE: &str = "\
Uso:
  og-sigtool keygen --id <ID> --out <ARCHIVO>
  og-sigtool build --version <N> --rules <RUTA> [--hashes <ARCHIVO>]
                   [--notices <CARPETA>] [--published <FECHA>]
                   --key <ARCHIVO> --key-id <ID> --out <PAQUETE>
  og-sigtool verify <PAQUETE> [--public-key <ID> <CLAVE>]

keygen: crea un par de claves. Guarda la privada en ARCHIVO, que no debe
existir, y muestra la linea que hay que anadir a keys/release.txt. Hazlo en
un equipo sin conexion y guarda la clave privada fuera de linea.

build: comprueba que las reglas compilan y que la lista de hashes es valida,
y crea el paquete firmado.

  --version <N>        Version del paquete, de 1 a 9999999999. Se recomienda
                       AAAAMMDDNN; cada paquete debe superar al anterior
  --rules <RUTA>       Archivo .yar, o carpeta con archivos .yar/.yara
  --hashes <ARCHIVO>   Lista de malware conocido: <sha256> <nombre>
  --notices <CARPETA>  Archivos .txt o .md de licencias y atribuciones
  --published <FECHA>  Fecha de publicacion (por defecto, ahora), en UTC
  --key <ARCHIVO>      Clave privada creada con keygen
  --key-id <ID>        Identificador de esa clave en keys/release.txt

verify: comprueba la firma y el contenido de un paquete con las claves de
este programa, o con la clave publica indicada, y muestra su contenido.

Codigos de salida: 0 correcto, 1 paquete no valido, 2 error de uso o de E/S";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let result = match args.first().and_then(|arg| arg.to_str()) {
        Some("keygen") => keygen(&args[1..]),
        Some("build") => build(&args[1..]),
        Some("verify") => verify(&args[1..]),
        Some("--help" | "-h") => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some("--version" | "-V") => {
            println!("og-sigtool {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => Err(Failure::Usage("falta un comando valido".to_owned())),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(message)) => {
            eprintln!("og-sigtool: {message}\n\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Io(message)) => {
            eprintln!("og-sigtool: {message}");
            ExitCode::from(2)
        }
        Err(Failure::Invalid(message)) => {
            eprintln!("og-sigtool: {message}");
            ExitCode::from(1)
        }
    }
}

enum Failure {
    Usage(String),
    Io(String),
    /// The input (rules, hashes, package) is not valid.
    Invalid(String),
}

/// Options of the form `--name value`, plus positional arguments.
struct Options {
    values: Vec<(String, OsString)>,
    positional: Vec<OsString>,
}

impl Options {
    fn parse(args: &[OsString], names: &[&str]) -> Result<Self, Failure> {
        let mut options = Options {
            values: Vec::new(),
            positional: Vec::new(),
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some(name) if names.contains(&name) => {
                    if options.values.iter().any(|(existing, _)| existing == name) {
                        return Err(Failure::Usage(format!("{name} aparece dos veces")));
                    }
                    let value = args
                        .next()
                        .ok_or_else(|| Failure::Usage(format!("{name} necesita un valor")))?;
                    options.values.push((name.to_owned(), value.clone()));
                }
                Some(name) if name.starts_with("--") => {
                    return Err(Failure::Usage(format!("opcion desconocida: {name}")));
                }
                _ => options.positional.push(arg.clone()),
            }
        }
        Ok(options)
    }

    fn get(&self, name: &str) -> Option<&OsString> {
        self.values
            .iter()
            .find(|(existing, _)| existing == name)
            .map(|(_, value)| value)
    }

    fn path(&self, name: &str) -> Option<PathBuf> {
        self.get(name).map(PathBuf::from)
    }

    fn text(&self, name: &str) -> Result<Option<String>, Failure> {
        self.get(name)
            .map(|value| {
                value
                    .to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Failure::Usage(format!("{name}: valor no valido")))
            })
            .transpose()
    }

    fn required_path(&self, name: &str) -> Result<PathBuf, Failure> {
        self.path(name)
            .ok_or_else(|| Failure::Usage(format!("falta {name}")))
    }

    fn required_text(&self, name: &str) -> Result<String, Failure> {
        self.text(name)?
            .ok_or_else(|| Failure::Usage(format!("falta {name}")))
    }
}

fn io(path: &Path, error: impl std::fmt::Display) -> Failure {
    Failure::Io(format!("{}: {error}", path.display()))
}

fn keygen(args: &[OsString]) -> Result<(), Failure> {
    let options = Options::parse(args, &["--id", "--out"])?;
    if !options.positional.is_empty() {
        return Err(Failure::Usage(
            "keygen no admite argumentos sueltos".to_owned(),
        ));
    }
    let id = options.required_text("--id")?;
    let out = options.required_path("--out")?;

    let key = SigningKey::generate().map_err(|error| Failure::Io(error.to_string()))?;
    // Checks the id before anything is written.
    let public = TrustedKey::of(&key, &id).map_err(|error| Failure::Usage(error.to_string()))?;

    let mut file = File::create_new(&out).map_err(|error| io(&out, error))?;
    writeln!(file, "{}", key.to_text()).map_err(|error| io(&out, error))?;
    file.sync_all().map_err(|error| io(&out, error))?;

    println!("Clave privada guardada en {}", out.display());
    println!("Guardala fuera de linea. Anade esta linea a keys/release.txt:");
    println!("{} {}", public.id, key.public_key_text());
    Ok(())
}

fn build(args: &[OsString]) -> Result<(), Failure> {
    let options = Options::parse(
        args,
        &[
            "--version",
            "--rules",
            "--hashes",
            "--notices",
            "--published",
            "--key",
            "--key-id",
            "--out",
        ],
    )?;
    if !options.positional.is_empty() {
        return Err(Failure::Usage(
            "build no admite argumentos sueltos".to_owned(),
        ));
    }

    let version: u64 = options
        .required_text("--version")?
        .parse()
        .ok()
        .filter(|version| (1..=MAX_VERSION).contains(version))
        .ok_or_else(|| Failure::Usage(format!("--version debe ir de 1 a {MAX_VERSION}")))?;
    let published = match options.text("--published")? {
        Some(text) => Timestamp::parse(&text)
            .ok_or_else(|| Failure::Usage(format!("--published: fecha no valida: {text}")))?,
        None => Timestamp::from_system_time(SystemTime::now()),
    };
    let key_path = options.required_path("--key")?;
    let key_text = fs::read_to_string(&key_path).map_err(|error| io(&key_path, error))?;
    let key = SigningKey::from_text(&key_text).map_err(|error| io(&key_path, error))?;
    let key_id = options.required_text("--key-id")?;
    let out = options.required_path("--out")?;

    let rules_path = options.required_path("--rules")?;
    let sources = load_rule_sources(&rules_path).map_err(|error| Failure::Io(error.to_string()))?;
    let engine = YaraEngine::from_sources(sources.iter().map(|source| source.text.as_str()))
        .map_err(|error| Failure::Invalid(format!("las reglas no compilan\n{error}")))?;
    let rules_count = engine.rule_count();
    let attributions = engine.attributions();
    drop(engine);

    let mut parts = rule_parts(&rules_path, sources)?;
    let without_author = attributions
        .iter()
        .filter(|rule| rule.author.is_none())
        .count();
    parts.push(PartData {
        name: ATTRIBUTIONS_PART.to_owned(),
        data: attributions_text(&attributions).into_bytes(),
    });
    if let Some(path) = options.path("--hashes") {
        let text = fs::read_to_string(&path).map_err(|error| io(&path, error))?;
        MemoryHashBlocklist::parse(&text)
            .map_err(|error| Failure::Invalid(format!("{}: {error}", path.display())))?;
        parts.push(PartData {
            name: "hashes.txt".to_owned(),
            data: text.into_bytes(),
        });
    }
    if let Some(folder) = options.path("--notices") {
        for part in notice_parts(&folder)? {
            if part.name == ATTRIBUTIONS_PART {
                return Err(Failure::Usage(format!(
                    "{ATTRIBUTIONS_PART} lo genera la herramienta; cambia el nombre de ese archivo"
                )));
            }
            parts.push(part);
        }
    }

    // Checked before writing: the key must be the one named.
    let public =
        TrustedKey::of(&key, &key_id).map_err(|error| Failure::Usage(error.to_string()))?;
    let package = build_package(version, published, &key_id, &key, &parts)
        .map_err(|error| Failure::Invalid(error.to_string()))?;
    // A package that does not verify with its own key is never written.
    verify_package(&package, &[public])
        .map_err(|error| Failure::Invalid(format!("el paquete creado no verifica: {error}")))?;

    let mut file = File::create(&out).map_err(|error| io(&out, error))?;
    file.write_all(&package).map_err(|error| io(&out, error))?;
    file.sync_all().map_err(|error| io(&out, error))?;

    println!(
        "Paquete {} creado: version {version}, {rules_count} reglas en {} archivos, {} bytes",
        out.display(),
        parts
            .iter()
            .filter(|part| PartKind::of(&part.name) == Some(PartKind::Rules))
            .count(),
        package.len()
    );
    if without_author > 0 {
        println!(
            "Aviso: {without_author} reglas no tienen autor en sus metadatos; sus detecciones \
             se mostraran sin atribucion"
        );
    }
    Ok(())
}

/// Part that lists who wrote each rule (HU-57). Rule licences such as
/// DRL 1.1 require crediting the authors wherever the rules are shipped.
const ATTRIBUTIONS_PART: &str = "notices/rule-attributions.md";

/// The attributions file, generated from the metadata of every rule.
fn attributions_text(rules: &[RuleAttribution]) -> String {
    // A `|` would break the table, and a line break would end it.
    let cell = |value: &Option<String>| {
        value
            .as_deref()
            .unwrap_or("-")
            .replace('|', "\\|")
            .replace(['\r', '\n'], " ")
    };
    let mut text = format!(
        "# Atribuciones de las reglas\n\n\
         Este paquete contiene {} reglas YARA. Cada deteccion muestra el autor y el enlace de \
         la regla que la produjo.\n\n\
         | Regla | Autor | Licencia | Fuente |\n\
         | --- | --- | --- | --- |\n",
        rules.len()
    );
    for rule in rules {
        text.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            rule.rule,
            cell(&rule.author),
            cell(&rule.license),
            cell(&rule.reference)
        ));
    }
    text
}

/// Names each rule file after its path below the rules folder, in the form
/// the package format allows.
fn rule_parts(root: &Path, sources: Vec<RuleSource>) -> Result<Vec<PartData>, Failure> {
    let mut used = HashSet::new();
    let mut parts = Vec::with_capacity(sources.len());
    for source in sources {
        let relative = source.path.strip_prefix(root).unwrap_or(&source.path);
        let relative = if relative.as_os_str().is_empty() {
            source.path.file_name().map(Path::new).unwrap_or(relative)
        } else {
            relative
        };
        let stem = part_stem(&relative.with_extension(""));
        let mut name = format!("rules/{stem}.yar");
        let mut counter = 2;
        while !used.insert(name.clone()) {
            name = format!("rules/{stem}-{counter}.yar");
            counter += 1;
        }
        parts.push(PartData {
            name,
            data: source.text.into_bytes(),
        });
    }
    Ok(parts)
}

fn notice_parts(folder: &Path) -> Result<Vec<PartData>, Failure> {
    let mut files: Vec<PathBuf> = fs::read_dir(folder)
        .map_err(|error| io(folder, error))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| matches!(extension, "txt" | "md"))
        })
        .collect();
    files.sort();

    files
        .into_iter()
        .map(|path| {
            let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("txt");
            let stem = part_stem(
                &path
                    .with_extension("")
                    .file_name()
                    .map(PathBuf::from)
                    .unwrap_or_default(),
            );
            let data = fs::read(&path).map_err(|error| io(&path, error))?;
            Ok(PartData {
                name: format!("notices/{stem}.{extension}"),
                data,
            })
        })
        .collect()
}

/// Lower case letters, digits, `-`, `_` and `.`; anything else becomes `_`
/// and folders are joined with `-`.
fn part_stem(path: &Path) -> String {
    let joined = path
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("-");
    let mut stem: String = joined
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    stem = stem.trim_start_matches('.').to_owned();
    stem.truncate(90);
    if stem.is_empty() {
        stem.push_str("rules");
    }
    stem
}

fn verify(args: &[OsString]) -> Result<(), Failure> {
    // --public-key takes two values, so it is taken out first.
    let mut rest = Vec::new();
    let mut given_key = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--public-key" {
            let (Some(id), Some(key)) = (args.next(), args.next()) else {
                return Err(Failure::Usage(
                    "--public-key necesita <ID> <CLAVE>".to_owned(),
                ));
            };
            let key = TrustedKey::new(&id.to_string_lossy(), &key.to_string_lossy())
                .map_err(|error| Failure::Usage(error.to_string()))?;
            given_key = Some(key);
        } else {
            rest.push(arg.clone());
        }
    }
    let options = Options::parse(&rest, &[])?;
    let [path] = options.positional.as_slice() else {
        return Err(Failure::Usage("verify necesita un paquete".to_owned()));
    };
    let path = PathBuf::from(path);

    let keys = match given_key {
        Some(key) => vec![key],
        None => trusted_keys(),
    };
    let package = fs::read(&path).map_err(|error| io(&path, error))?;
    let verified = verify_package(&package, &keys)
        .map_err(|error| Failure::Invalid(format!("paquete no valido: {error}")))?;

    let sources: Vec<&str> = verified
        .parts_of(PartKind::Rules)
        .map(|part| std::str::from_utf8(&part.data).unwrap_or_default())
        .collect();
    let engine = YaraEngine::from_sources(sources)
        .map_err(|error| Failure::Invalid(format!("las reglas no compilan\n{error}")))?;

    println!("Paquete valido: {}", path.display());
    println!("  Version:   {}", verified.version());
    println!("  Publicado: {}", verified.manifest.published_at);
    println!("  Firmado:   {}", verified.manifest.key_id);
    println!("  SHA-256:   {}", verified.sha256);
    println!("  Reglas:    {}", engine.rule_count());
    for part in &verified.manifest.parts {
        println!("  {} ({} bytes)", part.name, part.size);
    }
    Ok(())
}
