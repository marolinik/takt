# TAKT One-Line Installer for Windows PowerShell (Fail-Closed SHA-256 Verification)
# Usage: irm https://raw.githubusercontent.com/marolinik/takt/main/install.ps1 | iex
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = if ($env:TAKT_REPO) { $env:TAKT_REPO } else { "marolinik/takt" }
$Version = if ($env:TAKT_VERSION) { $env:TAKT_VERSION } else { "latest" }
$InstallDir = if ($env:TAKT_INSTALL_DIR) { $env:TAKT_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "TAKT\bin" }

if ($Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
    throw "Invalid TAKT_REPO '$Repo' (expected owner/repo)."
}
if ($Version -ne "latest" -and $Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$') {
    throw "Invalid TAKT_VERSION '$Version' (expected 'latest' or vX.Y.Z)."
}

if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq "Arm64") {
    throw "Prebuilt Windows ARM64 release archives are not published yet. Build from source instead: cargo install --git https://github.com/$Repo --locked takt"
}
$Arch = "x86_64"
$Target = "${Arch}-pc-windows-msvc"
$Archive = "takt-$Target.zip"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("takt-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

if ($Version -eq "latest") {
    $ZipUrl = "https://github.com/$Repo/releases/latest/download/$Archive"
    $SumUrl = "https://github.com/$Repo/releases/latest/download/SHA256SUMS.txt"
} else {
    $ZipUrl = "https://github.com/$Repo/releases/download/$Version/$Archive"
    $SumUrl = "https://github.com/$Repo/releases/download/$Version/SHA256SUMS.txt"
}

Write-Host "Installing TAKT ($Target, version=$Version) into $InstallDir..." -ForegroundColor Cyan

try {
    $ZipPath = Join-Path $TmpDir $Archive
    $SumPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Invoke-WebRequest -Uri $ZipUrl -OutFile $ZipPath -UseBasicParsing
    Invoke-WebRequest -Uri $SumUrl -OutFile $SumPath -UseBasicParsing

    $Expected = $null
    foreach ($line in Get-Content -Path $SumPath) {
        $parts = ($line.Trim() -split '\s+')
        if ($parts.Length -ge 2 -and ($parts[1] -eq $Archive -or $parts[1] -eq "*$Archive")) {
            $Expected = $parts[0].ToLowerInvariant()
            break
        }
    }
    if (-not $Expected) {
        throw "SHA256SUMS.txt does not contain an entry for $Archive; refusing unverified install."
    }

    $Actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA-256 mismatch for $Archive! Expected $Expected, got $Actual."
    }
    Write-Host "SHA-256 verified ($Actual)." -ForegroundColor Green

    Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
    Copy-Item (Join-Path $TmpDir "takt.exe") (Join-Path $InstallDir "takt.exe") -Force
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

Write-Host "TAKT installed! Run 'takt studio' to launch TAKT Studio." -ForegroundColor Green
