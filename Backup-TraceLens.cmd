@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Virtual environment missing. Run Setup-TraceLens.cmd first.
  pause
  exit /b 1
)
echo Creating verified local backup of TraceLens encrypted vault...
".venv\Scripts\python.exe" -m tools.backup
if errorlevel 1 (
  pause
  exit /b 1
)
pause
exit /b 0
