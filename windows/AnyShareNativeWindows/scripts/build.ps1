[CmdletBinding()]
param(
    [string]$BuildDirectory = "",
    [string]$VisualStudioPath = "",
    [string]$CMakePath = "",
    [string]$NinjaPath = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ProjectRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($BuildDirectory)) {
    $BuildDirectory = Join-Path $ProjectRoot "build"
}

function Test-VisualStudioInstallation {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    return Test-Path -LiteralPath (Join-Path $Path "Common7\Tools\Launch-VsDevShell.ps1") -PathType Leaf
}

function Resolve-VisualStudioInstallation {
    param(
        [string]$RequestedPath
    )

    if (-not [string]::IsNullOrWhiteSpace($RequestedPath)) {
        $ResolvedRequestedPath = (Resolve-Path -LiteralPath $RequestedPath).Path
        if (-not (Test-VisualStudioInstallation -Path $ResolvedRequestedPath)) {
            throw "VisualStudioPath does not contain Common7\Tools\Launch-VsDevShell.ps1: $ResolvedRequestedPath"
        }
        return $ResolvedRequestedPath
    }

    $ProductRoots = @(
        (Join-Path $env:ProgramFiles "Microsoft Visual Studio"),
        (Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio")
    )
    $Candidates = foreach ($ProductRoot in $ProductRoots) {
        if (-not (Test-Path -LiteralPath $ProductRoot -PathType Container)) {
            continue
        }
        foreach ($VersionDirectory in Get-ChildItem -LiteralPath $ProductRoot -Directory -ErrorAction SilentlyContinue) {
            foreach ($EditionDirectory in Get-ChildItem -LiteralPath $VersionDirectory.FullName -Directory -ErrorAction SilentlyContinue) {
                if (Test-VisualStudioInstallation -Path $EditionDirectory.FullName) {
                    [PSCustomObject]@{
                        Path = $EditionDirectory.FullName
                        Version = $VersionDirectory.Name
                    }
                }
            }
        }
    }

    $Candidates = @($Candidates | Sort-Object Version, Path -Descending)
    if ($Candidates.Count -eq 0) {
        throw "No Visual Studio installation with the x64 C++ build tools was found. Install Desktop development with C++, or pass -VisualStudioPath <installation>."
    }
    return $Candidates[0].Path
}

function Resolve-BuildTool {
    param(
        [string]$RequestedPath,
        [string]$BundledPath,
        [string]$CommandName
    )

    if (-not [string]::IsNullOrWhiteSpace($RequestedPath)) {
        return (Resolve-Path -LiteralPath $RequestedPath).Path
    }
    if (-not [string]::IsNullOrWhiteSpace($BundledPath) -and (Test-Path -LiteralPath $BundledPath -PathType Leaf)) {
        return $BundledPath
    }
    $Command = Get-Command $CommandName -ErrorAction SilentlyContinue
    if ($null -eq $Command) {
        throw "Could not find $CommandName. Pass its full path explicitly."
    }
    return $Command.Source
}

$VisualStudioPath = Resolve-VisualStudioInstallation -RequestedPath $VisualStudioPath
$DevShellLauncher = Join-Path $VisualStudioPath "Common7\Tools\Launch-VsDevShell.ps1"
& $DevShellLauncher `
    -VsInstallationPath $VisualStudioPath `
    -Arch x64 `
    -HostArch x64 `
    -SkipAutomaticLocation `
    -NoLogo

$Compiler = Get-Command cl.exe -ErrorAction SilentlyContinue
if ($null -eq $Compiler) {
    throw "The Visual Studio developer environment did not expose the x64 C++ compiler."
}

$BundledCMake = Join-Path $VisualStudioPath "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
$BundledNinja = Join-Path $VisualStudioPath "Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"
$CMakePath = Resolve-BuildTool -RequestedPath $CMakePath -BundledPath $BundledCMake -CommandName "cmake"
$NinjaPath = Resolve-BuildTool -RequestedPath $NinjaPath -BundledPath $BundledNinja -CommandName "ninja"
$Python = Get-Command python -ErrorAction Stop

$CachePath = Join-Path $BuildDirectory "CMakeCache.txt"
if (Test-Path -LiteralPath $CachePath -PathType Leaf) {
    $CachedGenerator = Select-String -LiteralPath $CachePath -Pattern "^CMAKE_GENERATOR:INTERNAL=(.+)$" |
        Select-Object -First 1
    if ($null -ne $CachedGenerator -and $CachedGenerator.Matches[0].Groups[1].Value -ne "Ninja") {
        throw "BuildDirectory already uses generator '$($CachedGenerator.Matches[0].Groups[1].Value)'. Choose another -BuildDirectory or remove that build directory explicitly."
    }
}

Write-Host "Visual Studio: $VisualStudioPath ($env:VSCMD_VER)"
Write-Host "Compiler: $($Compiler.Source)"
Write-Host "CMake: $CMakePath"
Write-Host "Ninja: $NinjaPath"

& $CMakePath `
    -S $ProjectRoot `
    -B $BuildDirectory `
    -G "Ninja" `
    -DCMAKE_BUILD_TYPE=Release `
    "-DCMAKE_MAKE_PROGRAM=$NinjaPath"
if ($LASTEXITCODE -ne 0) {
    throw "CMake configuration failed with exit code $LASTEXITCODE"
}

& $CMakePath --build $BuildDirectory
if ($LASTEXITCODE -ne 0) {
    throw "Windows build failed with exit code $LASTEXITCODE"
}

$TestExecutable = Join-Path $BuildDirectory "anyshare_native_windows_tests.exe"
if (-not (Test-Path -LiteralPath $TestExecutable -PathType Leaf)) {
    throw "Native test executable was not produced: $TestExecutable"
}
& $TestExecutable
if ($LASTEXITCODE -ne 0) {
    throw "Native core tests failed with exit code $LASTEXITCODE"
}

& $Python.Source (Join-Path $ProjectRoot "tests\verify_windows_contract.py")
if ($LASTEXITCODE -ne 0) {
    throw "CFAPI source contract tests failed with exit code $LASTEXITCODE"
}

& (Join-Path $ProjectRoot "tests\package_identity_tests.ps1")
if ($LASTEXITCODE -ne 0) {
    throw "Package identity tests failed with exit code $LASTEXITCODE"
}

& (Join-Path $ProjectRoot "tests\uninstall_safety_tests.ps1") -BuildDirectory $BuildDirectory
if ($LASTEXITCODE -ne 0) {
    throw "Uninstall safety tests failed with exit code $LASTEXITCODE"
}

$Application = Join-Path $BuildDirectory "AnyShareNativeWindows.exe"
if (-not (Test-Path -LiteralPath $Application -PathType Leaf)) {
    throw "Application executable was not produced: $Application"
}

$PackageDirectory = Join-Path $BuildDirectory "package"
New-Item -ItemType Directory -Path (Join-Path $PackageDirectory "Assets") -Force | Out-Null
Copy-Item -LiteralPath $Application -Destination (Join-Path $PackageDirectory "AnyShareNativeWindows.exe") -Force
Copy-Item -LiteralPath (Join-Path $ProjectRoot "package\AppxManifest.xml") -Destination (Join-Path $PackageDirectory "AppxManifest.xml") -Force
Copy-Item -Path (Join-Path $ProjectRoot "package\Assets\*") -Destination (Join-Path $PackageDirectory "Assets") -Force

Write-Host "Built: $Application"
Write-Host "Package layout: $PackageDirectory"
Write-Host "Native tests: $TestExecutable"
Write-Host "Registration is a separate reviewed action and was not run."
