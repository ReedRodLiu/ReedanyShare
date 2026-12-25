[CmdletBinding()]
param(
    [string]$ProviderExecutable = "",
    [string]$SyncRoot = "",
    [string]$LocalVersionRoot = "",
    [string]$ConfigPath = "",
    [string]$PackageFullName = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ProviderExecutable)) {
    $ProviderExecutable = Join-Path $ProjectRoot "build\AnyShareNativeWindows.exe"
}
if (-not (Test-Path -LiteralPath $ProviderExecutable)) {
    throw "Provider executable not found: $ProviderExecutable"
}

$CurrentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$SyncRootId = "AnyShareNativeWindowsVersioned!$CurrentUserSid!CloudRoot"

function Get-VersionedSyncRootRegistration {
    $QueryScript = @"
`$type = [Type]::GetType('Windows.Storage.Provider.StorageProviderSyncRootManager, Windows.Storage, ContentType=WindowsRuntime')
if (`$null -eq `$type) { throw 'Windows.Storage.Provider.StorageProviderSyncRootManager is unavailable' }
`$root = `$type::GetCurrentSyncRoots() | Where-Object { `$_.Id -eq '$SyncRootId' } | Select-Object -First 1
if (`$null -eq `$root) { Write-Output 'NOTFOUND' } else { Write-Output ('FOUND|' + `$root.Id + '|' + `$root.Path.Path) }
"@
    $Output = @($QueryScript | powershell.exe -NoProfile -Command - 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "Windows PowerShell WinRT query failed: $($Output -join [Environment]::NewLine)"
    }
    return ($Output | Select-Object -Last 1)
}

function Invoke-DirectVersionedWinRtUnregister {
    $UnregisterScript = @"
`$type = [Type]::GetType('Windows.Storage.Provider.StorageProviderSyncRootManager, Windows.Storage, ContentType=WindowsRuntime')
if (`$null -eq `$type) { throw 'Windows.Storage.Provider.StorageProviderSyncRootManager is unavailable' }
try {
    `$type::Unregister('$SyncRootId')
    Write-Output 'UNREGISTERED'
} catch {
    `$hresult = `$_.Exception.HResult
    if (`$hresult -eq [int]0x80070490) {
        Write-Output 'ALREADY_UNREGISTERED'
    } else {
        Write-Output ('UNEXPECTED_HRESULT:' + `$hresult)
    }
}
"@
    $Output = @($UnregisterScript | powershell.exe -NoProfile -Command - 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "Windows PowerShell WinRT unregister failed: $($Output -join [Environment]::NewLine)"
    }
    return ($Output | Select-Object -Last 1)
}

if ([string]::IsNullOrWhiteSpace($SyncRoot)) {
    $Registration = Get-VersionedSyncRootRegistration
    if ($Registration -like "FOUND|*") {
        $Parts = $Registration -split '\|', 3
        if ($Parts.Count -ge 3 -and -not [string]::IsNullOrWhiteSpace($Parts[2])) {
            $SyncRoot = $Parts[2]
        }
    }
    if ([string]::IsNullOrWhiteSpace($SyncRoot)) {
        $SyncRoot = Join-Path ([System.IO.Path]::GetTempPath()) "anyshare-versioned-sync-root"
    }
}

$ProviderArguments = @("versioned-unregister", "--sync-root", $SyncRoot)
if (-not [string]::IsNullOrWhiteSpace($LocalVersionRoot)) {
    $ProviderArguments += @("--local-version-root", $LocalVersionRoot)
}
if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ProviderArguments += @("--config", $ConfigPath)
}

# Preflight protects local content, unsynced edits, pending reconciliation, and conflicts.
$PreflightExit = 0
try {
    & $ProviderExecutable @($ProviderArguments + @("--preflight-only"))
    $PreflightExit = $LASTEXITCODE
} catch {
    throw "Versioned uninstall preflight could not run: $($_.Exception.Message)"
}
if ($PreflightExit -eq 3) {
    Write-Host "Versioned uninstall preflight blocked. Resolve the listed local content and retry."
    exit 3
}
if ($PreflightExit -ne 0) {
    throw "Versioned uninstall preflight failed with exit code $PreflightExit"
}
if ($DryRun) {
    Write-Host "Versioned uninstall preflight passed (dry run; no registration or package was removed)."
    exit 0
}

# Unregister the versioned sync root at user scope before removing the package.
$NativeExit = 0
try {
    & $ProviderExecutable @ProviderArguments
    $NativeExit = $LASTEXITCODE
} catch {
    $NativeExit = 1
}
$DirectResult = $null
if ($NativeExit -ne 0) {
    $DirectResult = Invoke-DirectVersionedWinRtUnregister
    if ($DirectResult -notin @("UNREGISTERED", "ALREADY_UNREGISTERED")) {
        throw "Direct WinRT unregister returned an unexpected result: $DirectResult"
    }
}

$RegistrationAfter = Get-VersionedSyncRootRegistration
if ($RegistrationAfter -ne "NOTFOUND") {
    throw "Versioned sync root is still registered after uninstall preflight."
}

if (-not [string]::IsNullOrWhiteSpace($PackageFullName)) {
    Remove-AppxPackage -Package $PackageFullName -ErrorAction Stop
    Write-Host "Removed package after unregistering the versioned sync root."
}

Write-Host "Versioned sync root unregistered; local sync root contents were preserved."
