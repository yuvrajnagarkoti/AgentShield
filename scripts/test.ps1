# Runs the automated test suite against a separate database (agentshield_test).
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$exists = docker compose exec -T db psql -U agentshield -tAc "SELECT 1 FROM pg_database WHERE datname='agentshield_test'"
if ("$exists".Trim() -ne "1") { docker compose exec -T db createdb -U agentshield agentshield_test }
Set-Location "$root\backend"
uv run pytest
