@echo off
setlocal
cd /d "%~dp0"
set "NEXT_TELEMETRY_DISABLED=1"
set "PYTHONPATH="
echo === TraceLens First-Time Setup ===
if not exist ".venv\Scripts\python.exe" (
  echo Creating Python virtual environment...
  py -3.12 -c "import sys" >nul 2>&1
  if not errorlevel 1 (
    py -3.12 -m venv .venv || goto :failed
  ) else (
    where python >nul 2>&1 || goto :nopython
    python -m venv .venv || goto :failed
  )
)
echo Installing Python dependencies (requirements-dev.txt)...
".venv\Scripts\python.exe" -m pip install -r requirements-dev.txt || goto :failed
".venv\Scripts\python.exe" -c "from sklearn.ensemble import IsolationForest; print('ML engine ready')" || goto :failed
where npm >nul 2>&1 || goto :nonode
pushd ui
echo Installing frontend packages (npm ci)...
call npm ci || goto :failed
echo Running TypeScript check...
call npm run check || goto :failed
echo Building static frontend export...
call npm run build || goto :failed
popd
echo.
echo Setup complete! Double-click Start-TraceLens.cmd to launch TraceLens.
exit /b 0
:nopython
echo Python 3.12 not found. Install Python 3.12 (64-bit) with PATH enabled.
pause
exit /b 1
:nonode
echo Node.js/npm not found. Install Node.js 24 LTS to build the frontend from source.
pause
exit /b 1
:failed
echo Setup failed. Review the error above and see INSTALLATION.md.
pause
exit /b 1
