@echo off
setlocal
cd /d "%~dp0"
if exist "%~dp0dist\Atlas\Atlas.exe" (
  start "" "%~dp0dist\Atlas\Atlas.exe"
  exit /b
)
if exist "%~dp0dist\Atlas.exe" (
  start "" "%~dp0dist\Atlas.exe"
  exit /b
)
where pythonw.exe >nul 2>&1
if not errorlevel 1 (
  start "" pythonw.exe "%~dp0app.py"
  exit /b
)
where python.exe >nul 2>&1
if not errorlevel 1 (
  python.exe "%~dp0app.py"
  exit /b
)
echo Atlas necessite Python 3.12 ou plus recent.
echo Installez Python depuis https://www.python.org/downloads/windows/
pause
