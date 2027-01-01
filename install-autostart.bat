@echo off
cd /d "%~dp0"
schtasks /Create /TN "InfraPilot" /SC ONLOGON /TR "\"%~dp0run.bat\"" /F
if errorlevel 1 echo Echec de la creation de la tache planifiee.
pause
