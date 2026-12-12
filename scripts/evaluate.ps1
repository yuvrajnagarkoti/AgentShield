# Runs the 200-scenario evaluation (baseline vs protected) and writes results\<timestamp>_<llm>\.
#   scripts\evaluate.ps1                 # scripted worst-case model, 1 repetition
#   scripts\evaluate.ps1 -Llm ollama -Repetitions 3
param([string]$Llm = "scripted", [int]$Repetitions = 1)
$root = Split-Path -Parent $PSScriptRoot
Set-Location "$root\backend"
uv run python -m agentshield.simulator.runner --llm $Llm --repetitions $Repetitions
