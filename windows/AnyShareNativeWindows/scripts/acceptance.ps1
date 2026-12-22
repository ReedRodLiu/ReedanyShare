[CmdletBinding()]
param(
    [switch]$VerifyFileHashes
)

$ErrorActionPreference = "Stop"
$Application = Join-Path (Split-Path -Parent $PSScriptRoot) "build\AnyShareNativeWindows.exe"
if (-not (Test-Path -LiteralPath $Application)) {
    throw "Build first with scripts\build.ps1. Missing: $Application"
}

$Root = (& $Application path | Select-Object -First 1).Trim()
$Welcome = Join-Path $Root "Documents\welcome.txt"
$Sample = Join-Path $Root "Documents\Nested\sample.json"
$Version = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"

Write-Host "Windows product: $($Version.ProductName)"
Write-Host "Windows display version: $($Version.DisplayVersion)"
Write-Host "Windows build: $($Version.CurrentBuild).$($Version.UBR)"
Write-Host "Process architecture: $env:PROCESSOR_ARCHITECTURE"
Write-Host "Synthetic sync root: $Root"
Write-Host "Volume file system: $((Get-Item -LiteralPath $Root).PSDrive.FileSystem)"

if ($VerifyFileHashes) {
    $Expected = @{
        $Welcome = "B16DC2E0D515CDF842BB41B1B4749FA3CFC57A8A14FACF4DC01AE161A894F36F"
        $Sample = "EC2490CF95823A4F5799B65B0615AA81DF3AFBAF8C32D64EE0E7B4774F479A12"
    }
    foreach ($Entry in $Expected.GetEnumerator()) {
        if (-not (Test-Path -LiteralPath $Entry.Key -PathType Leaf)) {
            throw "Missing synthetic file: $($Entry.Key)"
        }
        $Actual = (Get-FileHash -LiteralPath $Entry.Key -Algorithm SHA256).Hash
        Write-Host "SHA-256 $($Entry.Key): $Actual"
        if ($Actual -ne $Entry.Value) {
            throw "SHA-256 mismatch for $($Entry.Key)"
        }
    }
} else {
    Write-Host "No file was opened or hashed. Browsing-only startup has no content-read side effect."
}

Write-Host "Launch the registered package with:"
Write-Host "  .\scripts\launch.ps1"
