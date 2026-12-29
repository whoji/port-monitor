@echo off
cd /d "%~dp0"
python "%~dp0autostart.py" enable --port 9999
wscript.exe "%~dp0start.vbs"
echo.
echo Local Port Monitor is now running at http://localhost:9999 and set to start automatically on Windows login.
pause
