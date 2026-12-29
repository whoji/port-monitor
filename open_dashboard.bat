@echo off
cd /d "%~dp0"
wscript.exe "%~dp0start.vbs"
timeout /t 1 /nobreak >nul
start "" "http://localhost:9999"
