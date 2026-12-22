Set-StrictMode -Version Latest

$script:SyntheticPackageName = "AnyShareNativeWindowsSynthetic"
$script:SyntheticPackagePublisher = "CN=AnyShareNativeWindowsSynthetic"
$script:SyntheticPackageArchitecture = "X64"
$script:SyntheticAppId = "App"

function Get-NormalizedWindowsPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return ""
    }

    $FullPath = [IO.Path]::GetFullPath($Path)
    return $FullPath.TrimEnd([char[]]@('\', '/'))
}

function Get-ExpectedSyntheticInstallLocation {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BuildDirectory
    )

    $PackageDirectory = Join-Path $BuildDirectory "package"
    if (-not (Test-Path -LiteralPath $PackageDirectory -PathType Container)) {
        throw "Package layout is missing. Run scripts\build.ps1 first: $PackageDirectory"
    }

    return (Get-NormalizedWindowsPath -Path (Resolve-Path -LiteralPath $PackageDirectory).Path)
}

function Get-SyntheticPackage {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExpectedInstallLocation
    )

    $ExpectedLocation = Get-NormalizedWindowsPath -Path $ExpectedInstallLocation
    $Candidates = @(Get-AppxPackage -Name $script:SyntheticPackageName -PackageTypeFilter Main -ErrorAction Stop)
    $MatchedPackages = @($Candidates | Where-Object {
        $_.Publisher -ceq $script:SyntheticPackagePublisher -and
        $_.Architecture.ToString() -ceq $script:SyntheticPackageArchitecture -and
        [StringComparer]::OrdinalIgnoreCase.Equals(
            (Get-NormalizedWindowsPath -Path $_.InstallLocation),
            $ExpectedLocation)
    })

    if ($MatchedPackages.Count -ne 1) {
        $Observed = if ($Candidates.Count -eq 0) {
            "<none>"
        } else {
            ($Candidates | ForEach-Object {
                "$($_.PackageFullName) [Publisher=$($_.Publisher), Architecture=$($_.Architecture), InstallLocation=$($_.InstallLocation)]"
            }) -join "; "
        }
        throw "Expected exactly one synthetic package at '$ExpectedLocation'. Observed: $Observed"
    }

    $Package = $MatchedPackages[0]
    $FamilyCollisions = @($Candidates | Where-Object {
        $_.PackageFamilyName -ceq $Package.PackageFamilyName -and
        $_.PackageFullName -cne $Package.PackageFullName
    })
    if ($FamilyCollisions.Count -ne 0) {
        throw "Package family '$($Package.PackageFamilyName)' is ambiguous for its application user model ID."
    }

    return $Package
}

function Invoke-SyntheticPackageCommand {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Package,
        [Parameter(Mandatory = $true)]
        [string]$Command,
        [string]$Arguments = ""
    )

    if ([string]::IsNullOrWhiteSpace($Package.PackageFamilyName)) {
        throw "The verified package has no package family name"
    }

    $Process = Invoke-CommandInDesktopPackage `
        -PackageFamilyName $Package.PackageFamilyName `
        -AppId $script:SyntheticAppId `
        -Command $Command `
        -Args $Arguments `
        -PreventBreakaway
    if ($null -eq $Process) {
        Write-Warning "The verified package did not return a process; continuing with independent post-condition verification."
        return $null
    }

    $Process.WaitForExit()
    $ExitCode = $Process.ExitCode
    if ($null -eq $ExitCode -or $ExitCode -ne 0) {
        throw "Packaged command failed with exit code $ExitCode"
    }
    return $ExitCode
}
