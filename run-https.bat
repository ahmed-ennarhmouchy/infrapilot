@echo off
cd /d "%~dp0"
set "PYTHONPATH=src"
where py >nul 2>nul && (py -m infrapilot serve --host 0.0.0.0 --tls-cert data\cert.pem --tls-key data\key.pem) || (python -m infrapilot serve --host 0.0.0.0 --tls-cert data\cert.pem --tls-key data\key.pem)
pause
