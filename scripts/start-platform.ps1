# CyberTrace Intelligence - Windows launcher (Docker Desktop).
# Usage (PowerShell, from the repository folder):
#   powershell -ExecutionPolicy Bypass -File .\scripts\start-platform.ps1
#   powershell -ExecutionPolicy Bypass -File .\scripts\start-platform.ps1 -Stop
param([switch]$Stop)

$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host '[CyberTrace] Docker Desktop is not installed. Get it from https://www.docker.com/products/docker-desktop/ and start it.' -ForegroundColor Red
    exit 1
}
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host '[CyberTrace] Docker Desktop is installed but not running. Start it and wait for "Engine running".' -ForegroundColor Red
    exit 1
}

if ($Stop) {
    docker compose down
    exit $LASTEXITCODE
}

# First run: create .env with a random PostgreSQL password (never committed: .env is gitignored).
if (-not (Test-Path .env)) {
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $pg = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    (Get-Content .env.example) -replace '^POSTGRES_PASSWORD=$', "POSTGRES_PASSWORD=$pg" | Set-Content .env -Encoding ascii
    Write-Host '[CyberTrace] Created .env with a random PostgreSQL password.'
}

Write-Host '[CyberTrace] Building and starting PostgreSQL + Redis + Python analytics + Rust core (first build takes 5-15 min)...'
docker compose up --build -d
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '[CyberTrace] Waiting for http://127.0.0.1:8080 ...'
for ($i = 0; $i -lt 180; $i++) {
    try {
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://127.0.0.1:8080/api/v1/health | Out-Null
        break
    } catch { Start-Sleep -Seconds 2 }
}

Write-Host ''
Write-Host '[CyberTrace] Ready: http://127.0.0.1:8080' -ForegroundColor Green
Write-Host 'Sign in as "admin". Show the generated password with:'
Write-Host '  docker compose exec core-rust cat /var/lib/cybertrace/data/initial-admin-password.txt'
Start-Process 'http://127.0.0.1:8080'
