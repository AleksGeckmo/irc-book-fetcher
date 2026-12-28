@echo off
cd /d "%~dp0.."
echo Starting IRC Book Fetcher from source...
python src\app.py
if errorlevel 1 (
    echo.
    echo Program exited with an error. Press any key to close.
    pause >nul
)
