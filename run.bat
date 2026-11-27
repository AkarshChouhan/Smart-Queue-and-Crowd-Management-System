@echo off
title Smart Queue and Crowd Management System (SQCMS)
echo ============================================================
echo   Smart Queue and Crowd Management System (SQCMS)
echo   Medi-Caps University, Indore
echo ============================================================
echo.

cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [INFO] Virtual environment not found. Creating .venv...
    where uv >nul 2>&1
    if %errorlevel%==0 (
        uv venv .venv
        uv pip install --python .venv\Scripts\python.exe -r requirements.txt
    ) else (
        python -m venv .venv
        .venv\Scripts\python.exe -m pip install -r requirements.txt
    )
)

echo [INFO] Starting SQCMS server on http://127.0.0.1:5000 ...
echo [INFO] Press Ctrl+C in this window to stop the server.
echo.
start "" http://127.0.0.1:5000/login
".venv\Scripts\python.exe" app.py
pause
