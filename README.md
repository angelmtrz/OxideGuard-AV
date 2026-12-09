# OxideGuard AV

Antivirus libre para Windows, escrito en Rust. Analiza archivos con reglas [YARA](https://virustotal.github.io/yara-x/) mediante el motor `yara-x`, guarda su estado en SQLite y tiene una interfaz de escritorio hecha con Tauri y Vue.

> **Estado: en desarrollo, sin versión publicada.** Ya funcionan el escaneo bajo demanda, la cuarentena, el historial, las exclusiones, la actualización de firmas firmadas, la interfaz y el instalador. El servicio ya vigila en tiempo real los archivos que cambian y los programas que arrancan, pero todavía no los analiza: la protección en tiempo real está en construcción. Todavía no hay paquetes de firmas oficiales ni instalador firmado: no lo uses como única protección.

## Qué es y qué no es

OxideGuard es una **segunda capa de protección junto a Microsoft Defender**, no un sustituto.

- **No tiene driver de kernel.** Toda la protección funciona en modo usuario. Esto tiene una consecuencia importante: OxideGuard detecta y reacciona *después* de que un archivo se escriba o un programa arranque (en segundos o milisegundos), pero no puede impedir que se abra. Defender, que sigue activo, es quien bloquea antes.
- **Aporta** reglas YARA propias y de la comunidad, un historial y una cuarentena auditables y, en próximas versiones, detección de ransomware por comportamiento, control de USB y filtro de red.
- **Es software libre de verdad**: no hay edición de pago ni funciones reservadas.
- **Respeta la privacidad**: no envía telemetría ni archivos. La única conexión de red es la descarga de firmas, y solo si configuras una dirección de actualización.

## Funciones

| Función | Estado |
| --- | --- |
| Escaneo bajo demanda (rápido, completo y personalizado), con pausa y cancelación | Disponible |
| Caché de archivos limpios: no se vuelve a analizar lo que no ha cambiado | Disponible |
| Cuarentena cifrada, con restauración y eliminación | Disponible |
| Historial de eventos con filtros y exportación a CSV | Disponible |
| Exclusiones por ruta, extensión, proceso o hash | Disponible |
| Paquetes de firmas firmados con Ed25519 y actualización automática por HTTPS | Disponible |
| Interfaz de escritorio y notificaciones de Windows | Disponible |
| Escáner por línea de comandos (`og-cli`) | Disponible |
| Instalador | Disponible, sin firma de código |
| Vigilancia en tiempo real: cambios de archivos (registro de cambios de NTFS) e inicio de programas (ETW) | Disponible, solo registra; pendiente de verificar en una VM |
| Análisis en tiempo real de lo vigilado y respuesta automática | En desarrollo |
| Autoprotección del servicio y de sus archivos | Planificada |
| Anti-ransomware por comportamiento y señuelos | Planificada |
| Panel de protecciones de Windows (acceso controlado a carpetas y reglas ASR de Defender) | Planificada |
| Análisis de USB, filtro de red con WFP, escaneo programado | Planificada |

## Hoja de ruta

| Hito | Contenido | Estado |
| --- | --- | --- |
| M1 | Motor de escaneo y escáner por línea de comandos | Hecho |
| M2 | Servicio, base de datos, cuarentena, firmas, interfaz e instalador | Hecho |
| M3 | Protección en tiempo real en modo usuario y autoprotección | En curso |
| M4 | Anti-ransomware, USB, red y protecciones de Windows | Pendiente |

## Arquitectura

```
Interfaz (Tauri + Vue, usuario sin privilegios)
        │  Named Pipe con ACL, mensajes Protobuf
        ▼
Servicio og-service (SYSTEM)  ◄──  Windows: registro de cambios de NTFS, ETW
        │
        ├─ Motor YARA (yara-x)
        ├─ SQLite: historial, exclusiones, cuarentena, caché
        └─ Almacén de cuarentena cifrado
```

El servicio es un workspace de Cargo organizado por capas (Clean Architecture). Las dependencias apuntan siempre hacia el dominio:

| Crate | Contenido |
| --- | --- |
| `og-domain` | Entidades y puertos. Sin dependencias (CI lo comprueba). |
| `og-application` | Casos de uso: escanear, poner en cuarentena, restaurar, actualizar firmas, gestionar exclusiones. |
| `og-infra-*` | Adaptadores: YARA, sistema de archivos, SQLite, Named Pipe, actualizaciones, vigilancia en tiempo real y Windows. Solo `og-infra-windows` puede usar `unsafe`. |
| `og-signatures` | Formato, firma y verificación de los paquetes de firmas. |
| `og-proto` | Mensajes entre el servicio y la interfaz. |
| `og-service`, `og-cli`, `og-sigtool` | Ejecutables: servicio, escáner y herramienta del publicador de firmas. |
| `ui/` | Interfaz de escritorio (workspace aparte). |

## Compilar

Requisitos:

- Windows 10 22H2 o Windows 11, x64.
- [Rust](https://rustup.rs/) estable (el archivo `rust-toolchain.toml` lo selecciona).
- Visual Studio Build Tools 2022 con la carga de trabajo "Desarrollo para el escritorio con C++".
- Node.js 24, solo para la interfaz y el instalador.

```powershell
# Servicio, escáner y bibliotecas
cargo build --workspace --locked
cargo test --workspace --locked

# Interfaz
cd ui
npm ci
npx tauri build
```

Instalador NSIS (compila todo y deja el instalador en `ui/src-tauri/target/release/bundle/nsis/`):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-installer.ps1
```

## Probarlo sin instalar

`og-cli` analiza archivos con las reglas que le indiques, sin servicio ni permisos de administrador. Por ejemplo, con una regla para el archivo de prueba EICAR:

```powershell
@'
rule eicar_test_file {
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}
'@ | Set-Content eicar.yar

cargo run --release --bin og-cli -- scan C:\ruta\a\analizar --rules eicar.yar
```

El código de salida es 0 si no hay amenazas y 1 si las hay, así que sirve en scripts. `og-cli --help` muestra el resto de comandos.

Defender probablemente borrará un archivo EICAR antes de que lo analices: para probar, excluye una carpeta de prueba en Defender.

## Firmas

Las firmas se distribuyen como paquetes firmados con Ed25519. El programa solo acepta paquetes firmados con las claves que lleva compiladas. Las compilaciones de depuración también aceptan una clave de pruebas pública. Todavía no se publican paquetes oficiales.

Las reglas de la comunidad que se distribuyan mantendrán su licencia original y su atribución. Cada detección muestra el autor y el origen de la regla.

## Seguridad

Un antivirus corre con privilegios máximos y procesa archivos hostiles a propósito, así que cualquier fallo importa. Si encuentras una vulnerabilidad, **no abras un issue público**: comunícala de forma privada en la pestaña *Security* del repositorio, opción *Report a vulnerability*.

## Contribuir

Los issues y pull requests son bienvenidos. Antes de enviar un cambio:

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

CI ejecuta además `cargo-deny` para las licencias y las vulnerabilidades de las dependencias. Todo bloque `unsafe` debe llevar un comentario que explique por qué es correcto.

## Licencia

[Mozilla Public License 2.0](LICENSE).
