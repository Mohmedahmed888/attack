@echo off
setlocal EnableExtensions
chcp 65001 >nul 2>&1
REM Trailing backslash in "%~dp0" breaks quotes; use . to anchor path
cd /d "%~dp0."
set "ROOT=%CD%"
title Security Lab
echo Starting Security Lab GUI...
python "%ROOT%\gui_launcher.py"
if errorlevel 1 (
  echo.
  echo ERROR: Run: pip install -r "%ROOT%\requirements.txt"
  echo.
  pause
  exit /b 1
)
endlocal
