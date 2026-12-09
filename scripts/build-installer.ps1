# Builds the OxideGuard installer (HU-25): the service, the command line and
# the window in release mode, packed by Tauri into an NSIS installer.
#
# Needs: Rust (MSVC), Node and the Build Tools in the environment (run it
# from a "Developer PowerShell" or after vcvars64.bat).
#
# Signing: with no certificate the installer is built unsigned. With one,
# set OG_SIGN_THUMBPRINT to the certificate's SHA-1 thumbprint (installed
# in the user's or the machine's store) and Tauri signs every program and
# the installer. For a cloud signing service, set OG_SIGN_COMMAND instead to
# a command with %1 where the file goes (Tauri's bundle.windows.signCommand).

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$triple = "x86_64-pc-windows-msvc"
$maxInstallerBytes = 30MB # RNF-07

Push-Location $root
try {
    cargo build --release --locked -p og-service -p og-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

    $binaries = Join-Path $root "ui\src-tauri\binaries"
    New-Item -ItemType Directory -Force $binaries | Out-Null
    foreach ($name in "og-service", "og-cli") {
        Copy-Item "target\release\$name.exe" (Join-Path $binaries "$name-$triple.exe") -Force
    }

    $config = @("--config", "src-tauri/tauri.bundle.conf.json")
    if ($env:OG_SIGN_THUMBPRINT) {
        $signing = @{ bundle = @{ windows = @{
            certificateThumbprint = $env:OG_SIGN_THUMBPRINT
            digestAlgorithm       = "sha256"
            timestampUrl          = "http://timestamp.digicert.com"
        } } }
        $config += @("--config", ($signing | ConvertTo-Json -Depth 5 -Compress))
    } elseif ($env:OG_SIGN_COMMAND) {
        $signing = @{ bundle = @{ windows = @{ signCommand = $env:OG_SIGN_COMMAND } } }
        $config += @("--config", ($signing | ConvertTo-Json -Depth 5 -Compress))
    } else {
        Write-Warning "Sin certificado: el instalador queda sin firmar."
    }

    Push-Location ui
    try {
        npm ci
        if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
        npx tauri build @config
        if ($LASTEXITCODE -ne 0) { throw "tauri build failed" }
    } finally {
        Pop-Location
    }

    $installer = Get-ChildItem "ui\src-tauri\target\release\bundle\nsis\*-setup.exe" |
        Sort-Object LastWriteTime | Select-Object -Last 1
    $size = $installer.Length
    "{0}: {1:N1} MB" -f $installer.FullName, ($size / 1MB)
    if ($size -gt $maxInstallerBytes) {
        throw "El instalador ocupa mas de 30 MB (RNF-07)"
    }
} finally {
    Pop-Location
}
