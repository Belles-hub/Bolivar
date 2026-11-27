@echo off
cd /d "%~dp0"
".venv\Scripts\python.exe" app\web.py
if errorlevel 1 pause
