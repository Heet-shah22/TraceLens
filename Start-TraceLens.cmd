@echo off
setlocal
cd /d "%~dp0"
set "NEXT_TELEMETRY_DISABLED=1"
set "PYTHONPATH="
if not exist ".venv\Scripts\python.exe" (
  py -3.12 -m venv .venv || python -m venv .venv || goto :failed
)
".venv\Scripts\python.exe" -c "import uvicorn,fastapi,sklearn,cryptography,reportlab" >nul 2>&1
if errorlevel 1 (
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto :failed
)
if not exist "ui\out\index.html" (
  pushd ui
  call npm ci || goto :failed
  call npm run build || goto :failed
  popd
)
".venv\Scripts\python.exe" -m server.launch
if errorlevel 1 goto :failed
exit /b 0
:failed
echo Unable to start. Check Python 3.12 and see README.md for setup instructions.
pause
exit /b 1
