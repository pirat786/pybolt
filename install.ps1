$ErrorActionPreference = 'Stop'

function Add-ToUserPath([string]$Dir) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @()
    if ($userPath) { $parts = $userPath -split ';' | Where-Object { $_ } }
    if ($parts -notcontains $Dir) {
        $newPath = ($parts + $Dir) -join ';'
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
        Write-Host "Added to User PATH: $Dir"
    }
    if (($env:PATH -split ';') -notcontains $Dir) {
        $env:PATH = "$Dir;$env:PATH"
    }
}

$isLocal = $PSScriptRoot -and (Test-Path (Join-Path $PSScriptRoot 'Cargo.toml')) -and (Test-Path (Join-Path $PSScriptRoot 'crates\cli'))

if ($isLocal) {
    Set-Location $PSScriptRoot
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw 'Rust/Cargo not found. Install Rust from https://rustup.rs/ first.'
    }
    cargo install --path crates/stub --force
    cargo install --path crates/cli --force

    $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
    Add-ToUserPath $cargoBin
    Write-Host ''
    Write-Host 'Installed pybolt and pybolt-stub from source.'
    & (Join-Path $cargoBin 'pybolt.exe') doctor
    exit 0
}

$repo = if ($env:PYBOLT_REPO) { $env:PYBOLT_REPO } else { 'pirat786/pybolt' }

$binDir = Join-Path $env:LOCALAPPDATA 'pybolt\bin'
New-Item -ItemType Directory -Force -Path $binDir | Out-Null

$assetUrl = "https://github.com/$repo/releases/latest/download/pybolt-windows-x86_64.zip"
$tmpZip = Join-Path $env:TEMP "pybolt-install-$PID.zip"

try {
    Write-Host "Downloading PyBolt from $assetUrl ..."
    Invoke-WebRequest -Uri $assetUrl -OutFile $tmpZip -UseBasicParsing
    Expand-Archive -Path $tmpZip -DestinationPath $binDir -Force
    Remove-Item -Force $tmpZip -ErrorAction SilentlyContinue
} catch {
    Remove-Item -Force $tmpZip -ErrorAction SilentlyContinue
    if (Get-Command cargo -ErrorAction SilentlyContinue) {
        Write-Host "Prebuilt release not found; building from Git via cargo..." -ForegroundColor Yellow
        cargo install --git "https://github.com/$repo" pybolt-stub --force
        cargo install --git "https://github.com/$repo" pybolt --force
        $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
        Add-ToUserPath $cargoBin
        & (Join-Path $cargoBin 'pybolt.exe') doctor
        exit 0
    }
    throw
}

Add-ToUserPath $binDir
Write-Host ''
Write-Host "Installed pybolt and pybolt-stub to $binDir"
& (Join-Path $binDir 'pybolt.exe') doctor
