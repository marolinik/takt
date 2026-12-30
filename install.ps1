# TAKT One-Line Installer for Windows PowerShell
# Usage: irm https://raw.githubusercontent.com/marolinik/takt/main/install.ps1 | iex
$ErrorActionPreference = "Stop"

$Repo = if ($env:TAKT_REPO) { $env:TAKT_REPO } else { "marolinik/takt" }
$Version = if ($env:TAKT_VERSION) { $env:TAKT_VERSION } else { "latest" }
$InstallDir = if ($env:TAKT_INSTALL_DIR) { $env:TAKT_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "TAKT\bin" }

$Arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq "Arm64") { "aarch64" } else { "x86_64" }
$Target = "${Arch}-pc-windows-msvc"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("takt-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

$ZipUrl = if ($Version -eq "latest") {
    "https://github.com/$Repo/releases/latest/download/takt-$Target.zip"
} else {
    "https://github.com/$Repo/releases/download/$Version/takt-$Target.zip"
}

Write-Host "Installing TAKT ($Target) into $InstallDir..." -ForegroundColor Cyan

try {
    $ZipPath = Join-Path $TmpDir "takt.zip"
    Invoke-WebRequest -Uri $ZipUrl -OutFile $ZipPath -UseBasicParsing
    Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
    Copy-Item (Join-Path $TmpDir "takt.exe") (Join-Path $InstallDir "takt.exe") -Force
} catch {
    Write-Host "Prebuilt archive unavailable; falling back to local Cargo release build..." -ForegroundColor Yellow
    if (Test-Path ".\Cargo.toml") {
        cargo build --release
        Copy-Item ".\target\release\takt.exe" (Join-Path $InstallDir "takt.exe") -Force
    } else {
        cargo install --git "https://github.com/$Repo.git" --locked takt
    }
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath -or -not ($UserPath.Split(';') -contains $InstallDir)) {
    $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    Write-Host "Added $InstallDir to your User PATH." -ForegroundColor Green
}
if (-not ($env:Path.Split(';') -contains $InstallDir)) {
    $env:Path = "$InstallDir;$env:Path"
}

Write-Host "TAKT installed! Run 'takt studio' right now to launch TAKT Studio." -ForegroundColor Green
