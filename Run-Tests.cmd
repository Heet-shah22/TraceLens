@echo off
setlocal
cd /d "%~dp0"
set "NEXT_TELEMETRY_DISABLED=1"
set "PYTHONPATH="
if not exist ".venv\Scripts\python.exe" (
  echo Virtual environment missing. Run Setup-TraceLens.cmd first.
  pause
  exit /b 1
)
set "PYTHON=%~dp0.venv\Scripts\python.exe"
echo [1/4] Running unittest suite...
".venv\Scripts\python.exe" -m unittest tests.test_core -v || goto :failed
echo [2/4] Running full pytest suite...
".venv\Scripts\python.exe" -m pytest tests -q || goto :failed
echo [3/4] Running TypeScript checks...
pushd ui
call npm run check || goto :failed
echo [4/4] Running Playwright browser tests...
call npm test || goto :failed
popd
echo.
echo All TraceLens checks passed!
exit /b 0
:failed
echo Tests failed. Review the output above.
pause
exit /b 1
