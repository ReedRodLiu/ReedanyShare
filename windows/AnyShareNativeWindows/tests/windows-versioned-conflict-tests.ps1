param(
    [string]$BuildDirectory = ""
)

$ErrorActionPreference = "Stop"
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\..\.."))
$nativeRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
if ([string]::IsNullOrWhiteSpace($BuildDirectory)) {
    $BuildDirectory = Join-Path $nativeRoot "build"
}
$nativeTests = Join-Path $BuildDirectory "anyshare_native_windows_tests.exe"
if (-not (Test-Path -LiteralPath $nativeTests)) {
    throw "Native test executable not found. Build first: $nativeTests"
}

$pythonCandidate = Join-Path $repoRoot ".venv-win-external-py312\Scripts\python.exe"
if (Test-Path -LiteralPath $pythonCandidate) {
    $python = $pythonCandidate
} else {
    $python = "python"
}

$testRoot = Join-Path $env:TEMP ("anyshare-conflict-presentation-" + [guid]::NewGuid().ToString("N"))
$remoteRoot = Join-Path $testRoot "remote"
$tempDirectory = Join-Path $testRoot "temp"
New-Item -ItemType Directory -Path $remoteRoot, $tempDirectory -Force | Out-Null

try {
    $fixtureScript = @'
import json
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
remote_root = Path(sys.argv[2])
summary_path = Path(sys.argv[3])
sys.path.insert(0, str(repo_root))

from anyshare_bidir_sync.filesystem import FilesystemEndpoint
from anyshare_bidir_sync.versioned import VersionStore, build_version_catalog

store = VersionStore(FilesystemEndpoint(remote_root))
relative = "Shared/report.txt"
base = store.publish(relative, b"base-content")
left = store.publish(relative, b"left-head-content", parent_record_id=base.record_id)
right = store.publish(relative, b"right-head-content", parent_record_id=base.record_id)
catalog = build_version_catalog(store)
conflicts = catalog["conflicts"]
assert len(conflicts) == 1, "expected one forked conflict"
assert conflicts[0]["relative_path"] == relative
heads = sorted(conflicts[0]["head_record_ids"])
assert heads == sorted([left.record_id, right.record_id])
(remote_root / "catalog.json").write_text(json.dumps(catalog), encoding="utf-8")
summary_path.write_text(
    json.dumps(
        {
            "left_id": left.record_id,
            "right_id": right.record_id,
            "left_sha256": left.sha256,
            "right_sha256": right.sha256,
        }
    ),
    encoding="utf-8",
)
'@
    $fixtureFile = Join-Path $testRoot "create_fork.py"
    Set-Content -LiteralPath $fixtureFile -Value $fixtureScript -Encoding UTF8
    $summaryPath = Join-Path $testRoot "fixture.json"
    & $python $fixtureFile $repoRoot $remoteRoot $summaryPath
    if ($LASTEXITCODE -ne 0) {
        throw "fork fixture creation failed with exit code $LASTEXITCODE"
    }
    $summary = Get-Content -LiteralPath $summaryPath -Raw | ConvertFrom-Json

    $parseOutput = & $nativeTests --parse-catalog (Join-Path $remoteRoot "catalog.json")
    if ($LASTEXITCODE -ne 0) {
        throw "catalog parse failed with exit code $LASTEXITCODE"
    }
    if (($parseOutput -join "`n") -notmatch "1 conflicts") {
        throw "catalog did not expose the expected conflict: $parseOutput"
    }

    $conflictRoot = Join-Path $testRoot ".anyshare-sync-conflicts"
    $relative = "Shared\report.txt"
    foreach ($pair in @(
            @{ Id = $summary.left_id; Expected = "left-head-content" },
            @{ Id = $summary.right_id; Expected = "right-head-content" })) {
        $prefix = $pair.Id.Substring(0, 12)
        $copyPath = Join-Path (Join-Path $conflictRoot $prefix) $relative
        & $nativeTests --fetch-record `
            --python $python `
            --local-version-root $remoteRoot `
            --working-dir $repoRoot `
            --temp-dir $tempDirectory `
            --record-id $pair.Id `
            --output $copyPath
        if ($LASTEXITCODE -ne 0) {
            throw "fetching conflict head failed with exit code $LASTEXITCODE"
        }
        if (-not (Test-Path -LiteralPath $copyPath)) {
            throw "conflict copy was not written"
        }
        $actual = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($copyPath))
        if ($actual -ne $pair.Expected) {
            throw "conflict copy bytes did not match the verified head"
        }
    }

    $noticePath = Join-Path $conflictRoot "Shared\report.txt.conflict.txt"
    & $nativeTests --write-conflict-notice `
        --relative-path "Shared/report.txt" `
        --record-id $summary.left_id `
        --record-id $summary.right_id `
        --output $noticePath
    if ($LASTEXITCODE -ne 0) {
        throw "writing conflict notice failed with exit code $LASTEXITCODE"
    }
    $notice = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($noticePath))
    if (-not $notice.Contains("检测到 AnyShare 同步冲突")) {
        throw "conflict notice is missing the Chinese conflict heading"
    }
    if (-not $notice.Contains("Compare the copies, keep the version you need")) {
        throw "conflict notice is missing remediation guidance"
    }
    $leftPrefix = $summary.left_id.Substring(0, 12)
    $rightPrefix = $summary.right_id.Substring(0, 12)
    if (-not $notice.Contains(".anyshare-sync-conflicts/$leftPrefix/Shared/report.txt") -or
        -not $notice.Contains(".anyshare-sync-conflicts/$rightPrefix/Shared/report.txt")) {
        throw "conflict notice does not list both local conflict copies"
    }

    Write-Host "PASS: forked versioned catalog is presented locally with both conflict copies and a conflict notice"
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
