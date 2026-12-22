[CmdletBinding()]
param(
    [string]$BuildDirectory = ""
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "package-identity.ps1")
$ProjectRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($BuildDirectory)) {
    $BuildDirectory = Join-Path $ProjectRoot "build"
}

$ExpectedInstallLocation = Get-ExpectedSyntheticInstallLocation -BuildDirectory $BuildDirectory
$Package = Get-SyntheticPackage -ExpectedInstallLocation $ExpectedInstallLocation
$Executable = Join-Path $Package.InstallLocation "AnyShareNativeWindows.exe"
if (-not (Test-Path -LiteralPath $Executable)) {
    throw "Packaged executable not found: $Executable"
}

Write-Host "Verified package: $($Package.PackageFullName)"
Write-Host "Packaged executable: $Executable"
Write-Host "Activating unregister through the verified package family: $($Package.PackageFamilyName)"

# First use the package-identity-bound executable so it can validate the fixed
# synthetic tree and placeholder identities before touching the Shell registration.
$PackagedResult = Invoke-SyntheticPackageCommand `
    -Package $Package `
    -Command $Executable `
    -Arguments "unregister"
if ($null -ne $PackagedResult -and $PackagedResult -ne 0) {
    throw "Packaged unregister failed with exit code $PackagedResult"
}

# The local Invoke-CommandInDesktopPackage implementation may not return a process
# object even when the packaged command has run. Keep an independent WinRT path
# that can be executed from Windows PowerShell 5.1, because Windows PowerShell 7
# cannot load this WinRT type on this machine.
$CurrentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$SyncRootId = "AnyShareNativeWindowsSynthetic!$CurrentUserSid!CloudRoot"

function Get-SyncRootRegistration {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SyncRootId
    )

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

function Invoke-DirectWinRtUnregister {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SyncRootId
    )

    $UnregisterScript = @"
`$type = [Type]::GetType('Windows.Storage.Provider.StorageProviderSyncRootManager, Windows.Storage, ContentType=WindowsRuntime')
if (`$null -eq `$type) { throw 'Windows.Storage.Provider.StorageProviderSyncRootManager is unavailable' }
`$id = '$SyncRootId'
try {
    `$type::Unregister(`$id)
    Write-Output 'UNREGISTERED'
} catch {
    `$hresult = `$_.Exception.HResult
    # ERROR_NOT_FOUND / ELEMENT_NOT_FOUND = 0x80070490 = -2147023728.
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

# Query the exact sync root ID before attempting the user-context WinRT call.
$RegistrationBefore = Get-SyncRootRegistration -SyncRootId $SyncRootId

# Prefer the real registered StorageFolder path reported by WinRT. This keeps
# the script correct when Windows redirects package storage (for example to
# D:\WpSystem\...). Only fall back to the conventional package LocalCache
# path when the exact sync root ID is not currently registered.
$RegisteredPath = $null
if ($RegistrationBefore -like "FOUND|*") {
    $RegistrationParts = $RegistrationBefore -split '\|', 3
    if ($RegistrationParts.Count -ge 3 -and -not [string]::IsNullOrWhiteSpace($RegistrationParts[2])) {
        $RegisteredPath = $RegistrationParts[2]
    }
}
$CloudRoot = if ([string]::IsNullOrWhiteSpace($RegisteredPath)) {
    Join-Path (Join-Path (Join-Path (Join-Path $env:LOCALAPPDATA "Packages") $Package.PackageFamilyName) "LocalCache\Local\AnyShareNativeWindowsSynthetic") "CloudRoot"
} else {
    $RegisteredPath
}

# Verify the synthetic directory and reject any unexpected files before unregister.
if (Test-Path -LiteralPath $CloudRoot) {
    $AllowedRelativePaths = @(
        "Documents\welcome.txt",
        "Documents\Nested\sample.json"
    )
    $ActualRelativeFiles = @(
        Get-ChildItem -LiteralPath $CloudRoot -Recurse -File -ErrorAction Stop |
            ForEach-Object {
                $_.FullName.Substring($CloudRoot.Length).TrimStart('\', '/')
            }
    )
    foreach ($RelativePath in $ActualRelativeFiles) {
        if ($AllowedRelativePaths -notcontains $RelativePath) {
            throw "Unexpected file in synthetic sync root before unregister: $RelativePath"
        }
    }
    foreach ($RelativePath in $AllowedRelativePaths) {
        $Candidate = Join-Path $CloudRoot $RelativePath
        if (-not (Test-Path -LiteralPath $Candidate)) {
            throw "Synthetic placeholder is missing before unregister: $Candidate"
        }
    }

    $CloudRootItem = Get-Item -LiteralPath $CloudRoot -Force
    if (-not ($CloudRootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        Write-Warning "Synthetic sync root is not currently a reparse point: $CloudRoot"
    }
} else {
    Write-Warning "Synthetic sync root does not exist: $CloudRoot"
}

# Independent, exact-ID WinRT unregister. The package-context executable above is
# authoritative; this call makes the operation idempotent if the package helper
# could not report a process object.
$DirectResult = Invoke-DirectWinRtUnregister -SyncRootId $SyncRootId
if ($DirectResult -notin @('UNREGISTERED', 'ALREADY_UNREGISTERED')) {
    throw "Direct WinRT unregister returned an unexpected result: $DirectResult"
}

# Post-condition 1: the exact sync root ID must no longer be registered.
$RegistrationAfter = Get-SyncRootRegistration -SyncRootId $SyncRootId
if ($RegistrationAfter -ne "NOTFOUND") {
    throw "Sync root is still registered after unregister: $SyncRootId"
}

# Post-condition 2: if the real path still exists, it must not be a reparse point.
if (Test-Path -LiteralPath $CloudRoot) {
    $PostItem = Get-Item -LiteralPath $CloudRoot -Force
    if ($PostItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "CloudRoot is still a reparse point after unregister: $CloudRoot"
    }
}

Write-Host "The package and fixed synthetic files were preserved."
