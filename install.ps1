# Install the AuthProxy connector (authproxy-connector) from its GitHub releases (Windows x86_64).
#
#   irm https://github.com/getauthproxy/connector/releases/latest/download/install.ps1 | iex
#
# Environment:
#   AUTHPROXY_CONNECTOR_VERSION      version to install, e.g. 0.1.0 (default: the latest release)
#   AUTHPROXY_CONNECTOR_INSTALL_DIR  where to put authproxy-connector.exe (default: %LOCALAPPDATA%\Programs\authproxy-connector\bin)
#   AUTHPROXY_CONNECTOR_DOWNLOAD_URL base URL of the release files (default: GitHub releases; for mirrors)
#
# The archive is checked against the release's SHA256SUMS before anything is installed. The
# install directory is added to the user PATH if it is not there yet.
#
# Everything runs in a child scope (`& { ... }`), so `irm | iex` leaves the caller's session
# preferences (ErrorActionPreference, strict mode, variables) untouched.
& {
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ProgressPreference = 'SilentlyContinue'

$Repo = 'getauthproxy/connector'
$Bin = 'authproxy-connector'
$Target = 'x86_64-pc-windows-msvc' # also runs on Windows on Arm, under x64 emulation

if (-not [Environment]::Is64BitOperatingSystem) {
    throw "authproxy-connector needs 64-bit Windows; see https://github.com/$Repo#install"
}

$Version = "$env:AUTHPROXY_CONNECTOR_VERSION".TrimStart('v')
if ($env:AUTHPROXY_CONNECTOR_DOWNLOAD_URL) {
    $Base = $env:AUTHPROXY_CONNECTOR_DOWNLOAD_URL.TrimEnd('/')
} elseif ($Version) {
    $Base = "https://github.com/$Repo/releases/download/v$Version"
} else {
    $Base = "https://github.com/$Repo/releases/latest/download"
}
$InstallDir = if ($env:AUTHPROXY_CONNECTOR_INSTALL_DIR) { $env:AUTHPROXY_CONNECTOR_INSTALL_DIR } else {
    Join-Path $env:LOCALAPPDATA 'Programs\authproxy-connector\bin'
}
$Asset = "$Bin-$Target.zip"

$Tmp = Join-Path ([IO.Path]::GetTempPath()) ("authproxy-connector-install-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $Tmp | Out-Null
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $label = if ($Version) { $Version } else { 'latest' }
    Write-Host "Downloading $Asset ($label)"
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Asset" -OutFile (Join-Path $Tmp $Asset)
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/SHA256SUMS" -OutFile (Join-Path $Tmp 'SHA256SUMS')

    $expected = $null
    foreach ($line in Get-Content (Join-Path $Tmp 'SHA256SUMS')) {
        $parts = $line -split '\s+', 2
        if ($parts.Count -eq 2 -and $parts[1].TrimStart('*') -eq $Asset) { $expected = $parts[0] }
    }
    if (-not $expected) { throw "$Asset is not listed in SHA256SUMS" }
    $actual = (Get-FileHash -Algorithm SHA256 -Path (Join-Path $Tmp $Asset)).Hash
    if ($actual -ne $expected) {
        throw "checksum mismatch for $Asset (expected $expected, got $($actual.ToLowerInvariant()))"
    }
    Write-Host 'Checksum OK'

    Expand-Archive -Path (Join-Path $Tmp $Asset) -DestinationPath $Tmp -Force
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $Exe = Join-Path $InstallDir "$Bin.exe"
    Copy-Item -Path (Join-Path $Tmp "$Bin-$Target\$Bin.exe") -Destination $Exe -Force
    Write-Host "Installed $(& $Exe --version) to $Exe"

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $Entries = if ($UserPath) { $UserPath -split ';' } else { @() }
    if ($Entries -notcontains $InstallDir) {
        $NewPath = (@($Entries | Where-Object { $_ }) + $InstallDir) -join ';'
        [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your user PATH (open a new terminal to use it)."
    }
} finally {
    Remove-Item -Recurse -Force -Path $Tmp -ErrorAction SilentlyContinue
}
}
