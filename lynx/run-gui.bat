@echo off
setlocal
cd /d "%~dp0"
set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (
  where python >nul 2>nul || (echo ERROR: Python was not found on PATH. Install Python 3.10+ from python.org, tick "Add python.exe to PATH", then re-run run-gui.bat. & pause & exit /b 1)
  python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul || (echo ERROR: Python 3.10 or newer is required. Install a current Python from python.org, then re-run run-gui.bat. & pause & exit /b 1)
  echo Creating project environment in .venv ...
  python -m venv .venv || (echo ERROR: Failed to create the .venv environment. See the error above, then re-run run-gui.bat. & pause & exit /b 1)
)
"%PY%" check_env.py >nul 2>nul
if errorlevel 1 (
  echo Flet is missing or incompatible in .venv - installing the pinned version from requirements-gui.txt ...
  "%PY%" -m pip install -r requirements-gui.txt || (echo ERROR: Dependency installation failed. Check your network connection and the pip output above, then re-run run-gui.bat. Nothing was installed system-wide. & pause & exit /b 1)
  "%PY%" check_env.py || (echo ERROR: Flet is still incompatible after installation. The message above explains the exact fix. & pause & exit /b 1)
)
"%PY%" check_env.py
"%PY%" gui.py
if errorlevel 1 pause
