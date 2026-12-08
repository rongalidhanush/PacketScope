@echo off
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo Python was not found. Install Python 3.10 or newer and enable Add Python to PATH.
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo Creating the PacketScope Python environment...
    python -m venv .venv
    if errorlevel 1 (
        echo Could not create the Python environment.
        pause
        exit /b 1
    )
)

".venv\Scripts\python.exe" -c "import fastapi, uvicorn, scapy, joblib, numpy, pandas, sklearn, multipart, httpx, pydantic" >nul 2>nul
if errorlevel 1 (
    echo Installing PacketScope requirements. This may take a few minutes the first time...
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 (
        echo Dependency installation failed. Check your internet connection and try again.
        pause
        exit /b 1
    )
)

start "PacketScope API" /D "%~dp0" cmd /k ""%~dp0.venv\Scripts\python.exe" -m uvicorn app:app --host 127.0.0.1 --port 8000"
start "PacketScope Website" /D "%~dp0" cmd /k ""%~dp0.venv\Scripts\python.exe" -m http.server 8080 --bind 127.0.0.1"
timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:8080"
echo PacketScope is starting. Keep both PacketScope windows open while you use the website.
endlocal
