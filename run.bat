@echo off
cd /d "%~dp0"
set "PYTHONPATH=src"
where py >nul 2>nul && (py -m infrapilot serve) || (python -m infrapilot serve)
pause
