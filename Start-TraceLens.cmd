@echo off
setlocal
cd /d "%~dp0"
set "NEXT_TELEMETRY_DISABLED=1"
set "PYTHONPATH="
set "PY_CMD="
if exist ".venv\Scripts\python.exe" (
  set "PY_CMD=.venv\Scripts\python.exe"
) else (
  where py >nul 2>&1 && py -3.12 -c "import sys" >nul 2>&1 && (
    py -3.12 -m venv .venv || goto :failed
  ) || (
    where python >nul 2>&1 || goto :nopython
    python -m venv .venv || goto :failed
  )
  set "PY_CMD=.venv\Scripts\python.exe"
)
"%PY_CMD%" -c "import uvicorn,fastapi,sklearn,cryptography,reportlab" >nul 2>&1
if errorlevel 1 (
  echo Installing missing Python dependencies...
  "%PY_CMD%" -m pip install -r requirements.txt || goto :failed
)
if not exist "ui\out\index.html" (
  echo Frontend static export missing. Building ui\out...
  pushd ui
  call npm ci || goto :failed
  call npm run build || goto :failed
  popd
)
echo Starting TraceLens local server...
"%PY_CMD%" -m server.launch
if errorlevel 1 goto :failed
exit /b 0
:nopython
echo Python 3.12 was not found on PATH. Install Python 3.12 (64-bit) and re-run Setup-TraceLens.cmd.
pause
exit /b 1
:failed
echo Unable to start TraceLens. Run Setup-TraceLens.cmd or see README.md for troubleshooting.
pause
exit /b 1
