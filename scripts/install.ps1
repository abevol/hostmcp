$ErrorActionPreference = "Stop"

$Repo = "abevol/hostmcp"
$InstallDir = if ($env:HOSTMCP_INSTALL_DIR) { $env:HOSTMCP_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "hostmcp\bin" }
$Version = if ($env:HOSTMCP_VERSION) { $env:HOSTMCP_VERSION.Trim() } else { "" }

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
}

$ArchRaw = $null
try {
    $ArchRaw = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
} catch {
    $ArchRaw = $env:PROCESSOR_ARCHITECTURE
}

switch ($ArchRaw.ToUpperInvariant()) {
    "X64"   { $Target = "x86_64-pc-windows-msvc" }
    "AMD64" { $Target = "x86_64-pc-windows-msvc" }
    "ARM64" { $Target = "aarch64-pc-windows-msvc" }
    default { throw "Unsupported Windows architecture: $ArchRaw" }
}

if (-not $Version) {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "hostmcp-installer" }
    $Tag = $Release.tag_name
    if (-not $Tag) {
        throw "Could not resolve latest release tag for $Repo."
    }
} elseif ($Version.StartsWith("v")) {
    $Tag = $Version
} else {
    $Tag = "v$Version"
}

$Archive = "hostmcp-$Tag-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("hostmcp-install-" + [guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Path $TempDir -Force | Out-Null
try {
    $ArchivePath = Join-Path $TempDir $Archive
    $SumsPath = Join-Path $TempDir "SHA256SUMS.txt"

    Write-Host "Downloading $Archive ($Tag)..."
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

    $Expected = $null
    foreach ($Line in (Get-Content -Path $SumsPath)) {
        $Trimmed = $Line.Trim()
        if (-not $Trimmed) { continue }
        $Parts = $Trimmed -split "\s+", 2
        if ($Parts.Count -eq 2) {
            $FileName = $Parts[1].TrimStart("*").Trim()
            if ($FileName -eq $Archive) {
                $Expected = $Parts[0].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $Expected) {
        throw "Checksum entry for $Archive not found in SHA256SUMS.txt."
    }

    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA-256 verification failed for $Archive (expected $Expected, actual $Actual)."
    }

    $ExtractDir = Join-Path $TempDir "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path (Join-Path $ExtractDir "hostmcp.exe") -Destination (Join-Path $InstallDir "hostmcp.exe") -Force
    $SidecarPath = Join-Path $ExtractDir "hostmcp-tsfunnel.exe"
    if (Test-Path $SidecarPath) {
        Copy-Item -Path $SidecarPath -Destination (Join-Path $InstallDir "hostmcp-tsfunnel.exe") -Force
    }

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathEntries = @()
    if ($UserPath) {
        $PathEntries = @($UserPath -split ";" | Where-Object { $_ -and $_.Trim() -ne "" })
    }
    $AlreadyPresent = $false
    foreach ($Entry in $PathEntries) {
        if ($Entry.TrimEnd("\").Equals($InstallDir.TrimEnd("\"), [System.StringComparison]::OrdinalIgnoreCase)) {
            $AlreadyPresent = $true
            break
        }
    }
    if (-not $AlreadyPresent) {
        $UpdatedPath = (@($PathEntries + $InstallDir) -join ";")
        [Environment]::SetEnvironmentVariable("Path", $UpdatedPath, "User")
        Write-Host "Added $InstallDir to user PATH (open a new terminal to refresh)."
    }

    Write-Host "Installed hostmcp ($Tag) to $InstallDir"
} finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
