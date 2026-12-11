[CmdletBinding()]
param(
    [ValidateSet("agent", "s3", "both")]
    [string]$Role = "agent",
    [string]$Version = "latest",
    [string]$InstallDir = "$env:LOCALAPPDATA\ShardVeil\bin",
    [string]$Repo = "m9rco/shardveil",
    [switch]$NoCompletions,
    [string]$LocalArchive = ""
)

$ErrorActionPreference = "Stop"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("shardveil-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    if ($LocalArchive -ne "") {
        if (-not (Test-Path $LocalArchive)) {
            throw "Local archive not found: $LocalArchive"
        }
        Write-Host "Installing from local archive $LocalArchive..."
        Expand-Archive -Path $LocalArchive -DestinationPath $TmpDir -Force
    } else {
        $Arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq [System.Runtime.InteropServices.Architecture]::Arm64) {
            "aarch64"
        } else {
            "x86_64"
        }

        $Archive = "shardveil-windows-$Arch.zip"
        $BaseUrl = if ($Version -eq "latest") {
            "https://github.com/$Repo/releases/latest/download"
        } else {
            "https://github.com/$Repo/releases/download/$Version"
        }

        $ArchivePath = Join-Path $TmpDir $Archive
        $SumsPath = Join-Path $TmpDir "SHA256SUMS"

        Write-Host "Downloading $Archive from $BaseUrl..."
        Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
        Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsPath

        $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match "\s+$Archive$" } | Select-Object -First 1
        if (-not $ExpectedLine) {
            throw "Checksum entry for $Archive not found in SHA256SUMS"
        }
        $ExpectedHash = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
        $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $ArchivePath).Hash.ToLowerInvariant()

        if ($ExpectedHash -ne $ActualHash) {
            throw "SHA256 mismatch for $Archive : expected $ExpectedHash, got $ActualHash"
        }

        Expand-Archive -Path $ArchivePath -DestinationPath $TmpDir -Force
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

    $Bins = switch ($Role) {
        "agent" { @("shardveil") }
        "s3"    { @("shardveil-s3") }
        "both"  { @("shardveil", "shardveil-s3") }
    }

    foreach ($Name in $Bins) {
        $Exe = "$Name.exe"
        $Src = Join-Path $TmpDir $Exe
        if (-not (Test-Path $Src)) {
            throw "Binary $Exe missing from archive"
        }
        Copy-Item -Force $Src (Join-Path $InstallDir $Exe)
        Write-Host "Installed $(Join-Path $InstallDir $Exe)"
    }

    if ($Role -eq "agent" -or $Role -eq "both") {
        $DesktopSrc = Join-Path $TmpDir "shardveil-desktop.exe"
        if (Test-Path $DesktopSrc) {
            Copy-Item -Force $DesktopSrc (Join-Path $InstallDir "shardveil-desktop.exe")
            Write-Host "Installed $(Join-Path $InstallDir 'shardveil-desktop.exe')"
        }
    }

    # Add InstallDir to user PATH if missing
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    $PathParts = $UserPath -split ";" | Where-Object { $_ -ne "" }
    if ($PathParts -notcontains $InstallDir) {
        $NewPath = if ($UserPath -eq "") { $InstallDir } else { "$UserPath;$InstallDir" }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host "Added $InstallDir to user PATH"
    }

    # Install PowerShell completions by default
    if (-not $NoCompletions) {
        $CompDir = Join-Path $InstallDir "completions"
        New-Item -ItemType Directory -Force -Path $CompDir | Out-Null
        $InstalledScripts = @()

        foreach ($Name in $Bins) {
            $Bundled = Join-Path (Join-Path $TmpDir "completions") "_$Name.ps1"
            $Dst = Join-Path $CompDir "_$Name.ps1"
            if (Test-Path $Bundled) {
                Copy-Item -Force $Bundled $Dst
            } else {
                & (Join-Path $InstallDir "$Name.exe") completions powershell --out $Dst
            }
            $InstalledScripts += $Dst
            Write-Host "Installed PowerShell completion: $Dst"
        }

        if ($PROFILE) {
            $ProfileDir = Split-Path -Parent $PROFILE
            if ($ProfileDir) {
                New-Item -ItemType Directory -Force -Path $ProfileDir | Out-Null
            }
            if (-not (Test-Path $PROFILE)) {
                New-Item -ItemType File -Force -Path $PROFILE | Out-Null
            }
            $Existing = Get-Content -Raw -ErrorAction SilentlyContinue $PROFILE
            if (-not $Existing) { $Existing = "" }
            $MarkerStart = "# >>> shardveil completions >>>"
            $MarkerEnd = "# <<< shardveil completions <<<"
            $Lines = @($MarkerStart)
            foreach ($ScriptPath in $InstalledScripts) {
                $Lines += "if (Test-Path `"$ScriptPath`") { . `"$ScriptPath`" }"
            }
            $Lines += $MarkerEnd
            $Block = ($Lines -join "`r`n")

            if ($Existing -match [regex]::Escape($MarkerStart)) {
                $Updated = [regex]::Replace(
                    $Existing,
                    "$([regex]::Escape($MarkerStart))[\s\S]*?$([regex]::Escape($MarkerEnd))",
                    [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $Block }
                )
                Set-Content -Path $PROFILE -Value $Updated -Encoding UTF8
            } else {
                Add-Content -Path $PROFILE -Value ("`r`n" + $Block) -Encoding UTF8
            }
            Write-Host "Registered completions in PowerShell profile: $PROFILE"
        }
    }
}
finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
}
