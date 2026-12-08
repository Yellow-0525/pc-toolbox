@echo off
setlocal
cd /d "%~dp0"

where python >nul 2>&1
if errorlevel 1 goto nopython

echo Starting PDF tools...
python "%~dp0app.py"
if errorlevel 1 (
  echo.
  echo Startup failed, see the error above.
  echo.
  pause
)
exit /b 0

:nopython
echo.
echo Python was not found in PATH.
echo Install Python 3.9+ and make sure it is on PATH.
echo.
pause
exit /b 1
