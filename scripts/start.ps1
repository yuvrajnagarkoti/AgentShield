# Starts the database, the API (port 8000) and the dashboard (port 5173), each backend/frontend in its own window.
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
docker compose up -d db
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\backend'; uv run uvicorn agentshield.api.app:app --port 8000"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\frontend'; npm run dev"
Start-Sleep -Seconds 6
Start-Process "http://localhost:5173"
Write-Host "Dashboard: http://localhost:5173   API docs: http://localhost:8000/docs"
Write-Host "Demo logins: admin@acme.example / AgentShield@123 (see README for all users)"
