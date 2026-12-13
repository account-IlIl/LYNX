@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul || (echo Python not on PATH. Install Python 3.10+ and retry. & pause & exit /b 1)
python -c "import flet" >nul 2>nul || (echo Installing Flet... & python -m pip install -r requirements-gui.txt || (pause & exit /b 1))
python gui.py
if errorlevel 1 pause
