# build_msix.ps1
#
# Builds and packages the unified Windows MSIX for ReedAnyshare:
#   - anyshare-core.exe   (release build, workspace member)
#   - ReedAnyshare.exe    (Tauri GUI release build; staged from ReedAnyshare.exe or anyshare-gui.exe)
#   - AnyShareNativeWindows.exe (CfAPI provider built with CMake/Ninja/MSVC)
#   - Assets\*.png        (tile/store logos, taken from windows/AnyShareNativeWindows/package/Assets)
#   - expanded AppxManifest.xml from AppxManifest.xml.template
#
# Then packs with MakeAppx, optionally signs + verifies with SignTool, and generates
# ReedAnyshare.appinstaller from appinstaller.xml.template using the HTTPS -FeedBaseUrl.
#
# Run on a Windows 10/11 host in a normal PowerShell prompt (the provider build script
# bootstraps Visual Studio's developer shell itself). Requires: Rust/cargo, Node/npm,
# Visual Studio C++ build tools + CMake/Ninja, Windows SDK (MakeAppx/SignTool), Python.
#
# This script does NOT run on macOS/Linux; it is validated statically by
# tests/test_rust_packaging.py and must be exercised on a Windows host (HITL).
[CmdletBinding()]
param(
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",
    [string]$Publisher = "CN=ReedRod Lau",
    [string]$PublisherDisplayName = "ReedRod Lau",
    [string]$OutputDirectory = "",
    [string]$FeedBaseUrl = "",
    [string]$CertificatePath = "",
    [string]$CertificateThumbprint = "",
    [string]$CertificatePassword = "",
    [switch]$CertificateStoreMachine,
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [string]$PythonExe = "python",
    [string]$MakeAppxPath = "",
    [string]$SignToolPath = "",
    [switch]$SkipBuild,
    [switch]$StageOnly,
    [switch]$SkipSign,
    [switch]$SkipAppInstaller
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Format-LoggedArguments {
    param([Parameter(Mandatory = $true)][string[]]$ArgumentList)
    $redacted = @()
    for ($index = 0; $index -lt $ArgumentList.Count; $index++) {
        $argument = $ArgumentList[$index]
        if ($argument -eq "/p" -and ($index + 1) -lt $ArgumentList.Count) {
            $redacted += "/p"
            $redacted += "<redacted>"
            $index++
        } else {
            $redacted += $argument
        }
    }
    return ($redacted -join ' ')
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList
    )
    Write-Host "==> $FilePath $(Format-LoggedArguments -ArgumentList $ArgumentList)"
    & $FilePath @ArgumentList
    if ($LASTEXITCODE -ne 0) {
        throw "$FilePath failed with exit code $LASTEXITCODE"
    }
}

function Resolve-SdkTool {
    param(
        [string]$Requested,
        [Parameter(Mandatory = $true)][string]$ToolName
    )
    if (-not [string]::IsNullOrWhiteSpace($Requested)) {
        $resolved = Resolve-Path -LiteralPath $Requested -ErrorAction SilentlyContinue
        if ($null -eq $resolved) {
            throw "$ToolName was not found at '$Requested'"
        }
        return $resolved.Path
    }
    $command = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($null -ne $command) {
        return $command.Source
    }
    $programFilesX86 = [Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
    if (-not [string]::IsNullOrWhiteSpace($programFilesX86)) {
        $kitsRoot = Join-Path (Join-Path $programFilesX86 "Windows Kits") "10\bin"
        if (Test-Path -LiteralPath $kitsRoot -PathType Container) {
            $versions = Get-ChildItem -LiteralPath $kitsRoot -Directory | Sort-Object Name -Descending
            foreach ($versionDirectory in $versions) {
                $candidate = Join-Path (Join-Path $versionDirectory.FullName $Arch) $ToolName
                if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                    return $candidate
                }
            }
        }
    }
    throw "$ToolName was not found on PATH or in the Windows SDK. Install the Windows SDK or pass the explicit path."
}

function Expand-XmlTemplate {
    param(
        [Parameter(Mandatory = $true)][string]$TemplatePath,
        [Parameter(Mandatory = $true)][hashtable]$Replacements
    )
    $text = Get-Content -LiteralPath $TemplatePath -Raw -Encoding UTF8
    foreach ($key in $Replacements.Keys) {
        $text = $text.Replace($key, [string]$Replacements[$key])
    }
    if ($text -match "@@") {
        throw "Unreplaced placeholder remains in rendered template from $TemplatePath"
    }
    return $text
}

# --- Resolve repository, version, and options ---------------------------------
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$VerifyScript = Join-Path (Join-Path $RepoRoot "packaging\rust") "verify_versions.py"

Write-Host "==> Verifying version consistency"
& $PythonExe $VerifyScript --root $RepoRoot
if ($LASTEXITCODE -ne 0) {
    throw "Version consistency check failed (verify_versions.py exit $LASTEXITCODE)"
}
$versionOutput = & $PythonExe $VerifyScript --root $RepoRoot --print-version
if ($LASTEXITCODE -ne 0) {
    throw "Could not resolve package version (verify_versions.py exit $LASTEXITCODE)"
}
$Version = ([string]($versionOutput | Select-Object -First 1)).Trim()
if ([string]::IsNullOrWhiteSpace($Version)) {
    throw "verify_versions.py returned an empty version"
}
$Version4 = "$Version.0"

if ([string]::IsNullOrWhiteSpace($Publisher) -or $Publisher -notmatch "^(CN|O|OU|DC)=") {
    throw "Publisher must be a certificate subject distinguished name (for example CN=ReedRod Lau); got '$Publisher'"
}
if ([string]::IsNullOrWhiteSpace($PublisherDisplayName)) {
    throw "PublisherDisplayName must not be empty"
}
if ($CertificatePath -and $CertificateThumbprint) {
    throw "Pass either -CertificatePath or -CertificateThumbprint, not both"
}
if (-not $SkipSign -and -not $CertificatePath -and -not $CertificateThumbprint) {
    throw "Signing requires -CertificatePath (PFX) or -CertificateThumbprint (installed cert), or pass -SkipSign for an unsigned staging build"
}
if (-not [string]::IsNullOrWhiteSpace($CertificateThumbprint) -and $CertificateThumbprint -notmatch "^[0-9A-Fa-f]{40}$") {
    throw "CertificateThumbprint must be a 40-character SHA-1 hex thumbprint"
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path (Join-Path (Join-Path $RepoRoot "packaging\rust") "build") "windows"
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path
$BuildRoot = $OutputDirectory
$StageDirectory = Join-Path $OutputDirectory "stage"
$ProviderBuildDirectory = Join-Path $OutputDirectory "provider-build"

# --- Render AppxManifest.xml ----------------------------------------------------
$ManifestTemplatePath = Join-Path $PSScriptRoot "AppxManifest.xml.template"
$ManifestText = Expand-XmlTemplate -TemplatePath $ManifestTemplatePath -Replacements @{
    "@@PUBLISHER@@" = $Publisher
    "@@PUBLISHER_DISPLAY_NAME@@" = $PublisherDisplayName
    "@@PROCESSOR_ARCHITECTURE@@" = $Arch
}
$ManifestDocument = New-Object System.Xml.XmlDocument
$ManifestDocument.LoadXml($ManifestText)
$IdentityNode = $ManifestDocument.SelectSingleNode('/*[local-name()="Package"]/*[local-name()="Identity"]')
if ($null -eq $IdentityNode) {
    throw "Rendered AppxManifest.xml has no Identity element"
}
$PackageName = $IdentityNode.GetAttribute("Name")
$ManifestVersion = $IdentityNode.GetAttribute("Version")
if ($ManifestVersion -ne $Version4) {
    throw "AppxManifest.xml.template Identity Version '$ManifestVersion' does not match package version '$Version4'"
}

# --- Build binaries -------------------------------------------------------------
if (-not $SkipBuild) {
    Push-Location $RepoRoot
    try {
        Invoke-Checked "cargo" @("build", "--release", "-p", "anyshare-core")
    } finally {
        Pop-Location
    }

    # Tauri GUI: the updater artifact config is macOS-only; Windows updates flow through .appinstaller.
    $TauriOverridePath = Join-Path $BuildRoot "tauri.windows.config.json"
    $TauriOverride = "{ `"bundle`": { `"createUpdaterArtifacts`": false } }"
    [IO.File]::WriteAllText($TauriOverridePath, $TauriOverride, (New-Object System.Text.UTF8Encoding($false)))
    Push-Location (Join-Path $RepoRoot "gui")
    try {
        Invoke-Checked "npm" @("ci", "--no-audit", "--no-fund")
        Invoke-Checked "npx" @("tauri", "build", "--no-bundle", "--config", $TauriOverridePath)
    } finally {
        Pop-Location
    }

    $ProviderBuildScript = Join-Path (Join-Path (Join-Path (Join-Path $RepoRoot "windows") "AnyShareNativeWindows") "scripts") "build.ps1"
    if (-not (Test-Path -LiteralPath $ProviderBuildScript -PathType Leaf)) {
        throw "Provider build script not found: $ProviderBuildScript"
    }
    & $ProviderBuildScript -BuildDirectory $ProviderBuildDirectory
    if (-not (Test-Path -LiteralPath (Join-Path $ProviderBuildDirectory "AnyShareNativeWindows.exe") -PathType Leaf)) {
        throw "Provider build did not produce AnyShareNativeWindows.exe in $ProviderBuildDirectory"
    }
}

# --- Locate built executables ---------------------------------------------------
$ReleaseDirectory = Join-Path (Join-Path $RepoRoot "target") "release"
$CoreExe = Join-Path $ReleaseDirectory "anyshare-core.exe"
if (-not (Test-Path -LiteralPath $CoreExe -PathType Leaf)) {
    throw "Core executable not found: $CoreExe (run without -SkipBuild or build anyshare-core first)"
}
$GuiCandidates = @(
    (Join-Path $ReleaseDirectory "ReedAnyshare.exe"),
    (Join-Path $ReleaseDirectory "anyshare-gui.exe")
)
$GuiExe = ""
foreach ($candidate in $GuiCandidates) {
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        $GuiExe = $candidate
        break
    }
}
if ([string]::IsNullOrWhiteSpace($GuiExe)) {
    throw "Tauri GUI executable not found (looked for ReedAnyshare.exe and anyshare-gui.exe in $ReleaseDirectory)"
}
$ProviderExe = Join-Path $ProviderBuildDirectory "AnyShareNativeWindows.exe"
if (-not (Test-Path -LiteralPath $ProviderExe -PathType Leaf)) {
    throw "Provider executable not found: $ProviderExe (run without -SkipBuild or build the provider first)"
}

# --- Stage package layout -------------------------------------------------------
if (Test-Path -LiteralPath $StageDirectory) {
    Remove-Item -LiteralPath $StageDirectory -Recurse -Force
}
$StageAssets = Join-Path $StageDirectory "Assets"
New-Item -ItemType Directory -Path $StageAssets -Force | Out-Null
Copy-Item -LiteralPath $GuiExe -Destination (Join-Path $StageDirectory "ReedAnyshare.exe") -Force
Copy-Item -LiteralPath $CoreExe -Destination (Join-Path $StageDirectory "anyshare-core.exe") -Force
Copy-Item -LiteralPath $ProviderExe -Destination (Join-Path $StageDirectory "AnyShareNativeWindows.exe") -Force

$AssetSource = Join-Path (Join-Path (Join-Path (Join-Path $RepoRoot "windows") "AnyShareNativeWindows") "package") "Assets"
foreach ($requiredAsset in @("StoreLogo.png", "Square150x150Logo.png", "Square44x44Logo.png", "Wide310x150Logo.png")) {
    $assetPath = Join-Path $AssetSource $requiredAsset
    if (-not (Test-Path -LiteralPath $assetPath -PathType Leaf)) {
        throw "Required manifest asset missing: $assetPath"
    }
    Copy-Item -LiteralPath $assetPath -Destination (Join-Path $StageAssets $requiredAsset) -Force
}
[IO.File]::WriteAllText((Join-Path $StageDirectory "AppxManifest.xml"), $ManifestText, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "Staged MSIX layout: $StageDirectory"
Write-Host "  ReedAnyshare.exe <- $GuiExe"
Write-Host "  anyshare-core.exe <- $CoreExe"
Write-Host "  AnyShareNativeWindows.exe <- $ProviderExe"
if ($StageOnly) {
    Write-Host "StageOnly set; skipping MakeAppx/SignTool/appinstaller."
    exit 0
}

# --- Pack MSIX ------------------------------------------------------------------
$MakeAppx = Resolve-SdkTool -Requested $MakeAppxPath -ToolName "makeappx.exe"
$MsixName = "ReedAnyshare-$Version-$Arch.msix"
$MsixPath = Join-Path $OutputDirectory $MsixName
if (Test-Path -LiteralPath $MsixPath) {
    Remove-Item -LiteralPath $MsixPath -Force
}
Invoke-Checked $MakeAppx @("pack", "/d", $StageDirectory, "/p", $MsixPath, "/o")
if (-not (Test-Path -LiteralPath $MsixPath -PathType Leaf)) {
    throw "MakeAppx did not produce $MsixPath"
}

# --- Sign + verify MSIX ---------------------------------------------------------
if ($SkipSign) {
    Write-Warning "SkipSign set: $MsixName is unsigned and will not install on a normal Windows host until signed with a trusted certificate."
} else {
    $SignTool = Resolve-SdkTool -Requested $SignToolPath -ToolName "signtool.exe"
    $SignArguments = @("sign", "/fd", "SHA256")
    if ($CertificatePath) {
        $ResolvedCertificate = Resolve-Path -LiteralPath $CertificatePath -ErrorAction SilentlyContinue
        if ($null -eq $ResolvedCertificate) {
            throw "CertificatePath not found: $CertificatePath"
        }
        $SignArguments += @("/f", $ResolvedCertificate.Path)
        $EffectivePassword = $CertificatePassword
        if ([string]::IsNullOrEmpty($EffectivePassword)) {
            $envPassword = [Environment]::GetEnvironmentVariable("REEDANYSHARE_CERT_PASSWORD", "Process")
            if ([string]::IsNullOrEmpty($envPassword)) {
                $envPassword = [Environment]::GetEnvironmentVariable("ANYSHARE_CERT_PASSWORD", "Process")
            }
            if (-not [string]::IsNullOrEmpty($envPassword)) {
                $EffectivePassword = $envPassword
            }
        }
        if (-not [string]::IsNullOrEmpty($EffectivePassword)) {
            $SignArguments += @("/p", $EffectivePassword)
        }
    } else {
        $SignArguments += @("/sha1", $CertificateThumbprint)
        if ($CertificateStoreMachine) {
            $SignArguments += "/sm"
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($TimestampUrl)) {
        $SignArguments += @("/tr", $TimestampUrl, "/td", "SHA256")
    }
    $SignArguments += $MsixPath
    Invoke-Checked $SignTool $SignArguments
    Invoke-Checked $SignTool @("verify", "/pa", "/v", $MsixPath)
}

# --- Generate .appinstaller -----------------------------------------------------
$AppInstallerPath = Join-Path $OutputDirectory "ReedAnyshare.appinstaller"
if ($SkipAppInstaller) {
    Write-Warning "SkipAppInstaller set: no .appinstaller generated (MSIX auto-update not configured)."
} else {
    if ([string]::IsNullOrWhiteSpace($FeedBaseUrl)) {
        throw "-FeedBaseUrl is required to generate ReedAnyshare.appinstaller (for example https://downloads.example.com/reedanyshare/windows/stable)"
    }
    if ($FeedBaseUrl -notmatch "^https://[^\s/]+") {
        throw "-FeedBaseUrl must be an https:// URL; got '$FeedBaseUrl'"
    }
    $Base = $FeedBaseUrl.TrimEnd("/")
    $AppInstallerUri = "$Base/ReedAnyshare.appinstaller"
    $MsixUri = "$Base/$MsixName"
    $AppInstallerTemplatePath = Join-Path $PSScriptRoot "appinstaller.xml.template"
    $AppInstallerText = Expand-XmlTemplate -TemplatePath $AppInstallerTemplatePath -Replacements @{
        "@@PACKAGE_NAME@@" = $PackageName
        "@@PUBLISHER@@" = $Publisher
        "@@VERSION_4PART@@" = $Version4
        "@@APPINSTALLER_URI@@" = $AppInstallerUri
        "@@MSIX_URI@@" = $MsixUri
    }
    $AppInstallerDocument = New-Object System.Xml.XmlDocument
    $AppInstallerDocument.LoadXml($AppInstallerText)
    $AppInstallerRoot = $AppInstallerDocument.SelectSingleNode('/*[local-name()="AppInstaller"]')
    $MainBundleNode = $AppInstallerDocument.SelectSingleNode('/*[local-name()="AppInstaller"]/*[local-name()="MainBundle"]')
    if ($null -eq $AppInstallerRoot -or $null -eq $MainBundleNode) {
        throw "Rendered appinstaller XML is missing AppInstaller/MainBundle"
    }
    if ($AppInstallerRoot.GetAttribute("Version") -ne $Version4 -or $MainBundleNode.GetAttribute("Version") -ne $Version4) {
        throw "Rendered appinstaller Version does not match $Version4"
    }
    if ($MainBundleNode.GetAttribute("Uri") -ne $MsixUri -or $MainBundleNode.GetAttribute("Name") -ne $PackageName) {
        throw "Rendered appinstaller MainBundle Name/Uri mismatch"
    }
    [IO.File]::WriteAllText($AppInstallerPath, $AppInstallerText, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "Wrote $AppInstallerPath"
}

# --- Checksums + summary --------------------------------------------------------
$Hash = (Get-FileHash -LiteralPath $MsixPath -Algorithm SHA256).Hash.ToLowerInvariant()
$HashPath = "$MsixPath.sha256"
[IO.File]::WriteAllText($HashPath, "$Hash  $MsixName`r`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Host "MSIX: $MsixPath ($MsixName)"
Write-Host "SHA256: $Hash"
Write-Host "SHA256 file: $HashPath"
if (-not $SkipAppInstaller) {
    Write-Host "AppInstaller: $AppInstallerPath"
}
Write-Host "Signed: $(-not $SkipSign)"
