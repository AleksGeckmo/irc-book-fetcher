@echo off
cd /d "%~dp0.."
echo Starting IRC Book Fetcher from source...
where python >nul 2>&1
if %errorlevel%==0 (
    python src\app.py %*
) else (
    py -3 src\app.py %*
)
if errorlevel 1 (
    echo.
    echo Program exited with an error. Press any key to close.
    pause >nul
)
