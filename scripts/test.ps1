# Runs the automated test suite against a separate database (agentshield_test).
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
docker compose exec -T db psql -U agentshield -tc "SELECT 1 FROM pg_database WHERE datname='agentshield_test'" | Select-String 1 *> $null
if (-not $?) { docker compose exec -T db createdb -U agentshield agentshield_test }
Set-Location "$root\backend"
uv run pytest
