[CmdletBinding()]
param(
    [string]$BuildDirectory = ""
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot "package-identity.ps1")
if ([string]::IsNullOrWhiteSpace($BuildDirectory)) {
    $BuildDirectory = Join-Path $ProjectRoot "build"
}
$ExpectedInstallLocation = Get-ExpectedSyntheticInstallLocation -BuildDirectory $BuildDirectory
$Manifest = Join-Path $ExpectedInstallLocation "AppxManifest.xml"
if (-not (Test-Path -LiteralPath $Manifest)) {
    throw "Package manifest is missing. Run scripts\build.ps1 first: $Manifest"
}

Add-AppxPackage -Register $Manifest
$Package = Get-SyntheticPackage -ExpectedInstallLocation $ExpectedInstallLocation

$Aumid = "$($Package.PackageFamilyName)!$script:SyntheticAppId"
Write-Host "Registered: $($Package.PackageFullName)"
Write-Host "Launch: .\scripts\launch.ps1"
Write-Host "AUMID: $Aumid"
