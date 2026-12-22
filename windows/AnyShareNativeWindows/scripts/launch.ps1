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
$Aumid = "$($Package.PackageFamilyName)!$script:SyntheticAppId"
Start-Process -FilePath "explorer.exe" -ArgumentList "shell:AppsFolder\$Aumid"
Write-Host "Requested packaged launch for $Aumid"
