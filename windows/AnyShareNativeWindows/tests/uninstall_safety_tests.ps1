[CmdletBinding()]
param(
    [string]$BuildDirectory = ""
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($BuildDirectory)) {
    $BuildDirectory = Join-Path $ProjectRoot "build"
}
$Executable = Join-Path $BuildDirectory "AnyShareNativeWindows.exe"
if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) {
    throw "Provider executable was not produced: $Executable"
}

$Root = Join-Path ([System.IO.Path]::GetTempPath()) ("anyshare-uninstall-safety-" + [Guid]::NewGuid().ToString("N"))
$SyncRoot = Join-Path $Root "sync"
$StateRoot = Join-Path $Root "state"
New-Item -ItemType Directory -Path $SyncRoot -Force | Out-Null
New-Item -ItemType Directory -Path $StateRoot -Force | Out-Null

function Invoke-Preflight {
    & $Executable "versioned-unregister" "--sync-root" $SyncRoot "--local-version-root" $StateRoot "--preflight-only" 2>&1 | Out-Null
    return $LASTEXITCODE
}

try {
    $LocalFile = Join-Path $SyncRoot "Notes\local.txt"
    New-Item -ItemType Directory -Path (Split-Path -Parent $LocalFile) -Force | Out-Null
    Set-Content -LiteralPath $LocalFile -Value "local content" -Encoding UTF8
    $ExitCode = Invoke-Preflight
    if ($ExitCode -ne 3) {
        throw "Expected local content preflight to block with exit 3, got $ExitCode"
    }
    if (-not (Test-Path -LiteralPath $LocalFile)) {
        throw "Uninstall preflight must not delete or modify local content"
    }
    Write-Host "PASS: local content blocks uninstall preflight (exit 3)"

    $UninstallScript = Join-Path $ProjectRoot "scripts\uninstall-provider.ps1"
    $DryRunOutput = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $UninstallScript `
        -ProviderExecutable $Executable -SyncRoot $SyncRoot -LocalVersionRoot $StateRoot -DryRun 2>&1
    $DryRunExit = $LASTEXITCODE
    if ($DryRunExit -ne 3) {
        throw "Expected uninstall script dry-run to block with exit 3, got $DryRunExit"
    }
    if (-not (Test-Path -LiteralPath $LocalFile)) {
        throw "Blocked uninstall script must preserve local content"
    }
    Write-Host "PASS: uninstall script blocks dry-run with exit 3 and preserves contents"
    Remove-Item -LiteralPath $LocalFile -Force

    $UnsyncedPath = Join-Path $StateRoot "windows-versioned-unsynced.json"
    Set-Content -LiteralPath $UnsyncedPath -Encoding UTF8 `
        -Value '{"schema":"anyshare-windows-unsynced-v1","paths":["Docs/pending.txt"]}'
    $ExitCode = Invoke-Preflight
    if ($ExitCode -ne 3) {
        throw "Expected persisted unsynced state to block preflight with exit 3, got $ExitCode"
    }
    Remove-Item -LiteralPath $UnsyncedPath -Force
    Write-Host "PASS: persisted unsynced state blocks uninstall preflight"

    $ConflictPath = Join-Path $StateRoot "windows-versioned-conflicts.json"
    Set-Content -LiteralPath $ConflictPath -Encoding UTF8 `
        -Value '{"schema":"anyshare-windows-conflicts-v1","conflicts":[{"relative_path":"Docs/a.txt","head_record_ids":["a","b"]}]}'
    $ExitCode = Invoke-Preflight
    if ($ExitCode -ne 3) {
        throw "Expected persisted conflict state to block preflight with exit 3, got $ExitCode"
    }
    Remove-Item -LiteralPath $ConflictPath -Force
    Write-Host "PASS: conflict state blocks uninstall preflight"

    $ExitCode = Invoke-Preflight
    if ($ExitCode -ne 0) {
        throw "Expected clean sync root preflight to pass, got exit $ExitCode"
    }
    $CleanDryRun = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $UninstallScript `
        -ProviderExecutable $Executable -SyncRoot $SyncRoot -LocalVersionRoot $StateRoot -DryRun 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Expected uninstall script clean dry-run to exit 0, got $LASTEXITCODE"
    }
    Write-Host "PASS: clean sync root passes uninstall preflight and dry-run"

    $UninstallSource = Get-Content -LiteralPath $UninstallScript -Raw
    $UnregisterIndex = $UninstallSource.IndexOf("versioned-unregister")
    $RemovePackageIndex = $UninstallSource.IndexOf("Remove-AppxPackage")
    if ($UnregisterIndex -lt 0 -or $RemovePackageIndex -lt 0 -or $UnregisterIndex -ge $RemovePackageIndex) {
        throw "Uninstall script must unregister the versioned sync root before Remove-AppxPackage"
    }
    Write-Host "PASS: uninstall script orders unregister before package removal"
}
finally {
    Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
}
