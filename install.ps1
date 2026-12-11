[CmdletBinding()]
param(
    [ValidateSet("agent", "s3", "both")]
    [string]$Role = "both",
    [string]$Version = "latest",
    [string]$InstallDir = "$env:LOCALAPPDATA\ShardVeil\bin",
    [string]$Repo = "m9rco/shardveil"
)

$ErrorActionPreference = "Stop"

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

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("shardveil-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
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
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

    $Bins = switch ($Role) {
        "agent" { @("shardveil.exe") }
        "s3"    { @("shardveil-s3.exe") }
        "both"  { @("shardveil.exe", "shardveil-s3.exe") }
    }

    foreach ($Bin in $Bins) {
        $Src = Join-Path $TmpDir $Bin
        if (-not (Test-Path $Src)) {
            throw "Binary $Bin missing from archive"
        }
        Copy-Item -Force $Src (Join-Path $InstallDir $Bin)
        Write-Host "Installed $(Join-Path $InstallDir $Bin)"
    }
}
finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
}
