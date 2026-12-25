$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$buildScript = Join-Path $root "scripts\build.ps1"
$nativeTests = Join-Path $root "build\anyshare_native_windows_tests.exe"
$contractTests = Join-Path $root "tests\verify_windows_contract.py"
$providerSource = Get-Content (Join-Path $root "src\cfapi_provider.cpp") -Raw

Write-Host "Running Windows versioned on-demand resilience regression tests (issues #59-#64)."
& $buildScript
if ($LASTEXITCODE -ne 0) { throw "build.ps1 failed with exit code $LASTEXITCODE" }

& $nativeTests
if ($LASTEXITCODE -ne 0) { throw "native core tests failed with exit code $LASTEXITCODE" }

python $contractTests
if ($LASTEXITCODE -ne 0) { throw "contract tests failed with exit code $LASTEXITCODE" }

# Static safety checks for race-free behavior that requires the packaged provider.
$required = @(
    "kVersionedCatalogRefreshInterval{30000}",
    "IsCatalogRefreshDue(now, last_attempt)",
    "RunVersionedCatalogRefreshMonitor",
    "LoadCatalogCache(cache_path)",
    "IsRetryableVersionedFetchFailure(first_error.what(), 0)",
    "PersistUnsyncedPaths",
    "ClassifyExistingVersionedPlaceholder(",
    "CF_OPERATION_TYPE_ACK_DEHYDRATE",
    "MaterializeVersionedConflicts",
    "BuildVersionedConflictNoticeText",
    "FetchVerifiedRecord",
    ".anyshare-sync-conflicts",
    "windows-versioned-conflicts.json"
)
$resilienceHeader = Get-Content (Join-Path $root "src\versioned_resilience.h") -Raw
$resilienceSource = Get-Content (Join-Path $root "src\versioned_resilience.cpp") -Raw
foreach ($token in @("kVersionedCatalogRefreshInterval{30000}", "IsCatalogRefreshDue", "LoadCatalogCache", "IsRetryableVersionedFetchFailure")) {
    if ($providerSource.IndexOf($token) -lt 0 -and $resilienceHeader.IndexOf($token) -lt 0 -and $resilienceSource.IndexOf($token) -lt 0) {
        throw "Missing resilience token: $token"
    }
}
foreach ($token in $required) {
    if ($providerSource.IndexOf($token) -lt 0 -and $resilienceHeader.IndexOf($token) -lt 0 -and $resilienceSource.IndexOf($token) -lt 0) {
        throw "Missing provider resilience implementation: $token"
    }
}

& (Join-Path $root "tests\windows-versioned-conflict-tests.ps1")
if ($LASTEXITCODE -ne 0) { throw "windows-versioned-conflict-tests.ps1 failed with exit code $LASTEXITCODE" }

Write-Host "Windows versioned resilience regression tests passed."
