@echo off
setlocal
cd /d "%~dp0"
title Redmi Watch Bluetooth

if exist ".venv\ready" goto run

set "PY="
py -3 -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1 && set "PY=py -3"
if not defined PY python -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1 && set "PY=python"
if not defined PY (
  echo Python 3.10 or newer is needed.
  echo Install it from https://www.python.org/downloads/ and run this file again.
  pause
  exit /b 1
)

echo First start: installing the required packages. This happens only once.
%PY% -m venv .venv || goto failed
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt || goto failed
echo ok> ".venv\ready"

:run
".venv\Scripts\python.exe" -m watchapp %*
pause
exit /b

:failed
echo The installation did not finish. Check the internet connection and run this file again.
pause
exit /b 1
