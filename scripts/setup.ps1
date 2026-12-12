# AgentShield one-time setup on Windows (PowerShell).
#   powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
# Needs: Docker Desktop (for PostgreSQL + pgvector), uv (Python), Node.js 20+.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Need($cmd, $hint) {
  if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { Write-Host "Missing: $cmd. $hint" -ForegroundColor Red; exit 1 }
}
Need docker "Install Docker Desktop: https://www.docker.com/products/docker-desktop/"
Need uv     "Install uv: powershell -ExecutionPolicy ByPass -c `"irm https://astral.sh/uv/install.ps1 | iex`""
Need npm    "Install Node.js LTS: https://nodejs.org/"

if (-not (Test-Path ".env")) {
  $secret = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 48 | ForEach-Object { [char]$_ })
  (Get-Content ".env.example") -replace "AGENTSHIELD_JWT_SECRET=change-me", "AGENTSHIELD_JWT_SECRET=$secret" | Set-Content ".env"
  Write-Host "Created .env with a random JWT secret"
}

Write-Host "Starting PostgreSQL + pgvector in Docker..."
docker compose up -d db
for ($i = 0; $i -lt 40; $i++) {
  docker compose exec -T db pg_isready -U agentshield *> $null
  if ($LASTEXITCODE -eq 0) { break }
  Start-Sleep -Seconds 2
}

Write-Host "Installing backend (Python 3.12 via uv)..."
Push-Location backend
uv sync
uv run python -m agentshield.seed
Pop-Location

Write-Host "Installing dashboard..."
Push-Location frontend
npm install
Pop-Location

Write-Host "`nSetup done. Start everything with: powershell -ExecutionPolicy Bypass -File scripts\start.ps1" -ForegroundColor Green
