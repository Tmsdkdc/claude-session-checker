@echo off
setlocal
cd /d "%~dp0"
python -c "import requests" >nul 2>nul
if errorlevel 1 (
  echo Installing required Python package...
  python -m pip install -r requirements.txt
  if errorlevel 1 (
    echo Setup failed. Install Python 3.10 or later and try again.
    pause
    exit /b 1
  )
)
echo Open http://127.0.0.1:8765 in your browser.
python server.py %*
pause
