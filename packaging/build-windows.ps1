[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')]
    [string]$BuildId = [DateTime]::UtcNow.ToString("yyyyMMdd'T'HHmmssfff'Z'"),

    [string]$PythonLauncher = 'py'
)

$ErrorActionPreference = 'Stop'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'The Windows executable must be built on Windows.'
}

function Invoke-CheckedProcess {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Purpose
    )

    & $Executable @Arguments
    $processExitCode = $LASTEXITCODE
    if ($processExitCode -ne 0) {
        throw "$Purpose failed with exit code $processExitCode"
    }
}

function Get-CommandOutput {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Purpose
    )

    $output = & $Executable @Arguments
    $processExitCode = $LASTEXITCODE
    if ($processExitCode -ne 0) {
        throw "$Purpose failed with exit code $processExitCode"
    }
    return ($output -join "`n")
}

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$packagingRoot = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$buildBase = Join-Path $packagingRoot 'build-output\windows-amd64-py312'
$lockPath = Join-Path $repoRoot 'requirements.build.windows-amd64-py312.lock'
$specPath = Join-Path $packagingRoot 'AnyShareBidirSync.spec'
$freezeEntryPath = Join-Path $packagingRoot 'pyinstaller_entry.py'
$appEntryPath = Join-Path $repoRoot 'anyshare_bidir_sync\__main__.py'

if (-not (Test-Path -LiteralPath $appEntryPath -PathType Leaf)) {
    throw 'Expected application entry has not landed yet: anyshare_bidir_sync\__main__.py'
}
if (-not (Test-Path -LiteralPath $lockPath -PathType Leaf)) {
    throw 'Build lock file is missing.'
}
if (-not (Test-Path -LiteralPath $specPath -PathType Leaf)) {
    throw 'PyInstaller spec file is missing.'
}
if (-not (Test-Path -LiteralPath $freezeEntryPath -PathType Leaf)) {
    throw 'PyInstaller entry shim is missing.'
}

$buildOutputRoot = Join-Path $packagingRoot 'build-output'
if (Test-Path -LiteralPath $buildOutputRoot) {
    $buildOutputItem = Get-Item -LiteralPath $buildOutputRoot -Force
    if (($buildOutputItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'The packaging build-output directory must not be a symbolic link or junction.'
    }
}
if (Test-Path -LiteralPath $buildBase) {
    $existingBuildBase = Get-Item -LiteralPath $buildBase -Force
    if (($existingBuildBase.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'The target build directory must not be a symbolic link or junction.'
    }
}
New-Item -ItemType Directory -Path $buildBase -Force | Out-Null
$buildBaseItem = Get-Item -LiteralPath $buildBase -Force
if (($buildBaseItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'The target build directory must not be a symbolic link or junction.'
}
$buildBaseResolved = (Resolve-Path -LiteralPath $buildBase).Path.TrimEnd('\')
$packagingRootResolved = $packagingRoot.TrimEnd('\')
$expectedBuildBase = Join-Path $packagingRootResolved 'build-output\windows-amd64-py312'
if (-not [StringComparer]::OrdinalIgnoreCase.Equals($buildBaseResolved, $expectedBuildBase)) {
    throw 'Resolved build output path is not the dedicated packaging build directory.'
}

$buildRoot = Join-Path $buildBaseResolved $BuildId
if (Test-Path -LiteralPath $buildRoot) {
    throw "Build output already exists; choose a new BuildId for a clean run: $BuildId"
}
New-Item -ItemType Directory -Path $buildRoot | Out-Null

$venvPath = Join-Path $buildRoot 'venv'
$pythonPath = Join-Path $venvPath 'Scripts\python.exe'
$pipCachePath = Join-Path $buildRoot 'pip-cache'
$tempPath = Join-Path $buildRoot 'tmp'
$configPath = Join-Path $buildRoot 'pyinstaller-config'
$distPath = Join-Path $buildRoot 'dist'
$workPath = Join-Path $buildRoot 'work'
foreach ($directory in @($pipCachePath, $tempPath, $configPath, $distPath, $workPath)) {
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
}

$launcherCommand = Get-Command -Name $PythonLauncher -ErrorAction Stop
$launcherPath = $launcherCommand.Source
if ([string]::IsNullOrWhiteSpace($launcherPath)) {
    throw "Could not resolve Python launcher command: $PythonLauncher"
}

$environmentNames = @(
    'AS_BIDIR_REPO_ROOT',
    'AS_BIDIR_BUILD_ROOT',
    'PYTHONHASHSEED',
    'PYTHONDONTWRITEBYTECODE',
    'PYTHONUTF8',
    'PYTHONPATH',
    'PYINSTALLER_CONFIG_DIR',
    'PIP_CACHE_DIR',
    'TEMP',
    'TMP',
    'SOURCE_DATE_EPOCH'
)
$originalEnvironment = @{}
foreach ($name in $environmentNames) {
    $originalEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}

try {
    [Environment]::SetEnvironmentVariable('AS_BIDIR_REPO_ROOT', $repoRoot, 'Process')
    [Environment]::SetEnvironmentVariable('AS_BIDIR_BUILD_ROOT', $buildRoot, 'Process')
    [Environment]::SetEnvironmentVariable('PYTHONHASHSEED', '0', 'Process')
    [Environment]::SetEnvironmentVariable('PYTHONDONTWRITEBYTECODE', '1', 'Process')
    [Environment]::SetEnvironmentVariable('PYTHONUTF8', '1', 'Process')
    [Environment]::SetEnvironmentVariable('PYTHONPATH', $repoRoot, 'Process')
    [Environment]::SetEnvironmentVariable('PYINSTALLER_CONFIG_DIR', $configPath, 'Process')
    [Environment]::SetEnvironmentVariable('PIP_CACHE_DIR', $pipCachePath, 'Process')
    [Environment]::SetEnvironmentVariable('TEMP', $tempPath, 'Process')
    [Environment]::SetEnvironmentVariable('TMP', $tempPath, 'Process')
    [Environment]::SetEnvironmentVariable('SOURCE_DATE_EPOCH', '946684800', 'Process')

    $pythonProbe = 'import json, platform, struct, sys; print(json.dumps({"implementation": platform.python_implementation(), "version": platform.python_version(), "bits": struct.calcsize("P") * 8, "machine": platform.machine()}))'
    $launcherInfoText = Get-CommandOutput -Executable $launcherPath -Arguments @('-3.12', '-c', $pythonProbe) -Purpose 'CPython 3.12 launcher check'
    $launcherInfo = $launcherInfoText | ConvertFrom-Json
    if ($launcherInfo.implementation -ne 'CPython' -or -not $launcherInfo.version.StartsWith('3.12.') -or $launcherInfo.bits -ne 64 -or $launcherInfo.machine -notmatch '^(AMD64|x86_64)$') {
        throw 'Build requires 64-bit CPython 3.12 on Windows.'
    }

    Invoke-CheckedProcess -Executable $launcherPath -Arguments @('-3.12', '-m', 'venv', $venvPath) -Purpose 'Create isolated build environment'
    $venvInfoText = Get-CommandOutput -Executable $pythonPath -Arguments @('-c', $pythonProbe) -Purpose 'Verify isolated Python environment'
    $venvInfo = $venvInfoText | ConvertFrom-Json
    if ($venvInfo.implementation -ne 'CPython' -or -not $venvInfo.version.StartsWith('3.12.') -or $venvInfo.bits -ne 64 -or $venvInfo.machine -notmatch '^(AMD64|x86_64)$') {
        throw 'The created build environment is not 64-bit CPython 3.12.'
    }

    Invoke-CheckedProcess -Executable $pythonPath -Arguments @(
        '-m', 'pip', 'install',
        '--isolated',
        '--disable-pip-version-check',
        '--no-input',
        '--require-hashes',
        '--only-binary=:all:',
        '--index-url', 'https://pypi.org/simple',
        '--cache-dir', $pipCachePath,
        '-r', $lockPath
    ) -Purpose 'Install hash-locked build and runtime dependencies'

    Invoke-CheckedProcess -Executable $pythonPath -Arguments @(
        '-m', 'PyInstaller',
        '--noconfirm',
        '--clean',
        '--distpath', $distPath,
        '--workpath', $workPath,
        $specPath
    ) -Purpose 'Build Windows application bundle'

    $exePath = Join-Path $distPath 'AnyShareBidirSync\AnyShareBidirSync.exe'
    if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
        throw 'PyInstaller completed without the expected AnyShareBidirSync.exe.'
    }

    $installedPackagesText = Get-CommandOutput -Executable $pythonPath -Arguments @('-m', 'pip', 'list', '--format=json', '--disable-pip-version-check') -Purpose 'Record build dependency versions'
    $installedPackages = @($installedPackagesText | ConvertFrom-Json | ForEach-Object {
        [ordered]@{ name = $_.name; version = $_.version }
    })
    $gitHead = $null
    $sourceTreeDirty = $null
    $gitCommand = Get-Command -Name 'git' -ErrorAction SilentlyContinue
    if ($null -ne $gitCommand) {
        $gitHeadText = & $gitCommand.Source -C $repoRoot rev-parse HEAD 2>$null
        if ($LASTEXITCODE -eq 0) {
            $gitHead = ($gitHeadText -join '').Trim()
            $gitStatusText = & $gitCommand.Source -C $repoRoot status --porcelain --untracked-files=normal 2>$null
            if ($LASTEXITCODE -eq 0) {
                $sourceTreeDirty = -not [string]::IsNullOrWhiteSpace(($gitStatusText -join ''))
            }
        }
    }

    $lockHash = (Get-FileHash -LiteralPath $lockPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $exeHash = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = [ordered]@{
        buildId = $BuildId
        builtAtUtc = [DateTime]::UtcNow.ToString('o')
        target = 'windows-amd64'
        python = $venvInfo
        dependencyLock = [ordered]@{ path = 'requirements.build.windows-amd64-py312.lock'; sha256 = $lockHash }
        packages = $installedPackages
        source = [ordered]@{ gitHead = $gitHead; dirty = $sourceTreeDirty }
        executable = [ordered]@{ path = 'dist/AnyShareBidirSync/AnyShareBidirSync.exe'; sha256 = $exeHash }
        bundleMode = 'onedir'
        extraConfigStateOrCredentialFilesAddedAsData = $false
    }
    $manifestPath = Join-Path $buildRoot 'build-manifest.json'
    $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifestPath -Encoding UTF8

    Write-Output "Build complete: $exePath"
    Write-Output "SHA-256: $exeHash"
    Write-Output "Manifest: $manifestPath"
}
finally {
    foreach ($name in $environmentNames) {
        [Environment]::SetEnvironmentVariable($name, $originalEnvironment[$name], 'Process')
    }
}
