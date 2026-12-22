@echo off
cd /d "%~dp0backend"
if exist .venv\Scripts\activate.bat call .venv\Scripts\activate.bat
python db.py || (pause & exit /b)
start "LOOKALIKE" cmd /k python -m uvicorn main:app
timeout /t 3 >nul
start http://127.0.0.1:8000/app/
