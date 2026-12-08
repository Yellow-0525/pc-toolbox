@echo off
setlocal
cd /d "%~dp0"

where python >nul 2>&1
if errorlevel 1 goto nopython

rem Deleting under C:\Windows needs elevation, otherwise most items fail
rem with "access denied" that looks like a lock problem.
net session >nul 2>&1
if not errorlevel 1 goto run

echo Requesting administrator privileges...
powershell -NoProfile -Command "Start-Process -FilePath 'cmd.exe' -ArgumentList '/k python app.py' -WorkingDirectory $PWD.Path -Verb RunAs"
if errorlevel 1 goto elevatefail
exit /b 0

:elevatefail
echo.
echo Elevation was cancelled or failed.
echo Right-click this file and choose "Run as administrator".
echo.
pause
exit /b 1

:nopython
echo.
echo Python was not found in PATH.
echo Install Python 3.9+ (Anaconda is fine) and make sure it is on PATH.
echo.
pause
exit /b 1

:run
echo Starting C drive cleaner...
python "%~dp0app.py"
if errorlevel 1 (
  echo.
  echo Startup failed, see the error above.
  echo.
  pause
)
