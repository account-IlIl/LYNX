# LYNX GUI launcher (PowerShell). Usage: .\run-gui.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw "Python not on PATH. Install Python 3.10+ and retry." }
python -c "import flet" 2>$null
if ($LASTEXITCODE -ne 0) { python -m pip install -r requirements-gui.txt }
python gui.py
