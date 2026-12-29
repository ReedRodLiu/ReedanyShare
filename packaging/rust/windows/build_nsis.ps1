# build_nsis.ps1
#
# Builds the single-file Windows NSIS installer for ReedAnyshare with both the
# Tauri GUI and anyshare-core.exe bundled next to each other, so the GUI can
# spawn the daemon from its own installation directory without external setup.
#
# Prerequisites: Rust/cargo, Node/npm, Strawberry/native Windows Perl and
# Windows SDK rc.exe (for vendored OpenSSL and tauri-winres), Python.
[CmdletBinding()]
param(
    [string]$RootDirectory = "",
    [string]$CargoTargetDir = "",
    [switch]$SkipCoreBuild
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Checked {
    param([string]$File, [string[]]$Arguments, [string]$WorkingDirectory = "")
    Write-Host "==> $File $($Arguments -join ' ')"
    if ($WorkingDirectory) { Push-Location -LiteralPath $WorkingDirectory }
    try {
        & $File @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "$File failed with exit code $LASTEXITCODE"
        }
    } finally {
        if ($WorkingDirectory) { Pop-Location }
    }
}

if (-not $RootDirectory) {
    $RootDirectory = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
}
$RootDirectory = (Resolve-Path $RootDirectory).Path
$GuiDirectory = Join-Path $RootDirectory 'gui'
if (-not $CargoTargetDir) {
    $CargoTargetDir = Join-Path $RootDirectory 'target'
}
$ReleaseDirectory = Join-Path $CargoTargetDir 'release'
$env:CARGO_TARGET_DIR = $CargoTargetDir

Invoke-Checked 'python' @((Join-Path $RootDirectory 'packaging\rust\verify_versions.py'), '--root', $RootDirectory) $RootDirectory

if (-not $SkipCoreBuild) {
    Invoke-Checked 'cargo' @('build', '--release', '-p', 'anyshare-core') $RootDirectory
}

$triple = ((& rustc '-Vv' | Where-Object { $_ -match '^host:' } | Select-Object -First 1) -replace '^host:\s*', '').Trim()
if (-not $triple) { throw 'Could not determine Rust host target triple' }
$coreExe = Join-Path $ReleaseDirectory 'anyshare-core.exe'
if (-not (Test-Path -LiteralPath $coreExe)) {
    throw "Core executable not found: $coreExe"
}
# externalBin in tauri.windows.conf.json is resolved relative to gui/src-tauri,
# i.e. <root>/target/release, regardless of CARGO_TARGET_DIR.
$stageDirectory = Join-Path $RootDirectory 'target\release'
New-Item -ItemType Directory -Force -Path $stageDirectory | Out-Null
$staged = Join-Path $stageDirectory "anyshare-core-$triple.exe"
Copy-Item -LiteralPath $coreExe -Destination $staged -Force
Write-Host "==> Staged external binary $staged"

try {
    Invoke-Checked 'npx' @('tauri', 'build', '--bundles', 'nsis', '--config', 'src-tauri/tauri.windows.conf.json') $GuiDirectory
    $installer = Join-Path $ReleaseDirectory 'bundle\nsis\ReedAnyshare_0.1.0_x64-setup.exe'
    if (-not (Test-Path -LiteralPath $installer)) {
        throw "NSIS installer not found: $installer"
    }
    Write-Host "==> Installer: $installer ($((Get-Item -LiteralPath $installer).Length) bytes)"
} finally {
    Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
}
