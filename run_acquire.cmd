@echo off
rem Right-click this file and choose "Run as administrator".
cd /d "%~dp0"
if exist python\python.exe (
    python\python.exe -B acquire.py %*
) else (
    python -B acquire.py %*
)
pause
