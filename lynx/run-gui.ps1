# LYNX GUI launcher (PowerShell). Usage: .\run-gui.ps1
# Mirrors run-gui.bat: project .venv only, pinned Flet, compatibility checked
# before the UI opens, and a clear error (no GUI attempt) if install fails.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $py)) {
    if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
        throw "ERROR: Python was not found on PATH. Install Python 3.10+ from python.org, tick 'Add python.exe to PATH', then re-run run-gui.ps1."
    }
    python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
    if ($LASTEXITCODE -ne 0) {
        throw "ERROR: Python 3.10 or newer is required. Install a current Python from python.org, then re-run run-gui.ps1."
    }
    Write-Host "Creating project environment in .venv ..."
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) {
        throw "ERROR: Failed to create the .venv environment. See the error above, then re-run run-gui.ps1."
    }
}

& $py check_env.py | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Flet is missing or incompatible in .venv - installing the pinned version from requirements-gui.txt ..."
    & $py -m pip install -r requirements-gui.txt
    if ($LASTEXITCODE -ne 0) {
        throw "ERROR: Dependency installation failed. Check your network connection and the pip output above, then re-run run-gui.ps1. Nothing was installed system-wide."
    }
    & $py check_env.py
    if ($LASTEXITCODE -ne 0) {
        throw "ERROR: Flet is still incompatible after installation. The message above explains the exact fix."
    }
}

& $py check_env.py
& $py gui.py
