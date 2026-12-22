$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ProjectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $ProjectRoot "scripts\package-identity.ps1")

$script:CapturedFamily = $null
$script:CapturedAppId = $null
$script:CapturedCommand = $null
$script:CapturedArguments = $null
$script:CapturedPreventBreakaway = $false
$script:WaitedForExit = $false
$script:RequestedExitCode = 0

function Invoke-CommandInDesktopPackage {
    param(
        [string]$PackageFamilyName,
        [string]$AppId,
        [string]$Command,
        [Alias("Args")]
        [string]$Arguments,
        [switch]$PreventBreakaway
    )

    $script:CapturedFamily = $PackageFamilyName
    $script:CapturedAppId = $AppId
    $script:CapturedCommand = $Command
    $script:CapturedArguments = $Arguments
    $script:CapturedPreventBreakaway = $PreventBreakaway.IsPresent

    $Process = [PSCustomObject]@{ ExitCode = $script:RequestedExitCode }
    $Process | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value {
        $script:WaitedForExit = $true
    }
    return $Process
}

$Package = [PSCustomObject]@{
    PackageFamilyName = "AnyShareNativeWindowsSynthetic_verified"
    PackageFullName = "AnyShareNativeWindowsSynthetic_0.1.0.0_x64__verified"
}
$CommandPath = "C:\verified-package\AnyShareNativeWindows.exe"

$ExitCode = Invoke-SyntheticPackageCommand `
    -Package $Package `
    -Command $CommandPath `
    -Arguments "unregister"

if ($ExitCode -ne 0) {
    throw "Expected a zero exit code from the verified package"
}
if ($script:CapturedFamily -cne $Package.PackageFamilyName) {
    throw "Activation did not use the verified package family"
}
if ($script:CapturedAppId -cne $script:SyntheticAppId) {
    throw "Activation did not use the fixed packaged application ID"
}
if ($script:CapturedCommand -cne $CommandPath) {
    throw "Activation did not use the verified packaged executable"
}
if ($script:CapturedArguments -cne "unregister") {
    throw "Activation did not pass the unregister argument"
}
if (-not $script:CapturedPreventBreakaway) {
    throw "Activation did not keep child processes in the package identity"
}
if (-not $script:WaitedForExit) {
    throw "Activation did not wait for the packaged process"
}

$script:RequestedExitCode = 7
$Threw = $false
try {
    Invoke-SyntheticPackageCommand `
        -Package $Package `
        -Command $CommandPath `
        -Arguments "unregister" | Out-Null
} catch {
    $Threw = $true
    if ($_.Exception.Message -notmatch "exit code 7") {
        throw "Unexpected failure message: $($_.Exception.Message)"
    }
}
if (-not $Threw) {
    throw "A non-zero packaged process exit code should fail closed"
}

# A desktop package activation may legitimately return no process object on some
# Windows builds. The helper must not throw in that case; callers verify the
# resulting post-conditions instead.
$script:CapturedFamily = $null
$script:CapturedAppId = $null
$script:CapturedCommand = $null
$script:CapturedArguments = $null
$script:CapturedPreventBreakaway = $false
function Invoke-CommandInDesktopPackage {
    param(
        [string]$PackageFamilyName,
        [string]$AppId,
        [string]$Command,
        [Alias("Args")]
        [string]$Arguments,
        [switch]$PreventBreakaway
    )
    $script:CapturedFamily = $PackageFamilyName
    $script:CapturedAppId = $AppId
    $script:CapturedCommand = $Command
    $script:CapturedArguments = $Arguments
    $script:CapturedPreventBreakaway = $PreventBreakaway.IsPresent
    return $null
}

$NullResult = Invoke-SyntheticPackageCommand `
    -Package $Package `
    -Command $CommandPath `
    -Arguments "unregister"
if ($null -ne $NullResult) {
    throw "A missing desktop package process should return null instead of an exit code"
}

Write-Host "package identity tests passed"
