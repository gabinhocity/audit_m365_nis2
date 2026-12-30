@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Audit-M365.ps1" %*
echo.
pause
