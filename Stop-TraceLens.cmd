@echo off
setlocal
echo Stopping TraceLens local server processes only...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$homeDir = if ($env:TRACELENS_HOME) { $env:TRACELENS_HOME } else { Join-Path $env:USERPROFILE '.tracelens' };" ^
  "$pidFile = Join-Path $homeDir 'tracelens.pid';" ^
  "$stopped = 0;" ^
  "if (Test-Path -LiteralPath $pidFile) {" ^
  "  try {" ^
  "    $info = Get-Content -LiteralPath $pidFile -Raw | ConvertFrom-Json;" ^
  "    $proc = Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$info.pid) -ErrorAction SilentlyContinue;" ^
  "    if ($proc -and $proc.CommandLine -like '*server.launch*') {" ^
  "      Stop-Process -Id $proc.ProcessId -Force -ErrorAction Stop;" ^
  "      Write-Host ('Stopped TraceLens PID ' + $proc.ProcessId + ' (port ' + $info.port + ').');" ^
  "      $stopped++" ^
  "    }" ^
  "  } catch {}" ^
  "  Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue" ^
  "};" ^
  "if ($stopped -eq 0 -and -not $env:TRACELENS_HOME) {" ^
  "  $extras = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*TraceLens*server.launch*' -or ($_.CommandLine -like '*-m server.launch*' -and $_.ExecutablePath -like '*TraceLens*') };" ^
  "  foreach ($p in $extras) {" ^
  "    try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; Write-Host ('Stopped TraceLens PID ' + $p.ProcessId + '.'); $stopped++ } catch {}" ^
  "  }" ^
  "};" ^
  "if ($stopped -eq 0) { Write-Host 'No running TraceLens server was found.' }"
exit /b 0
