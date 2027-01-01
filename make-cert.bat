@echo off
cd /d "%~dp0"
where openssl >nul 2>nul
if errorlevel 1 goto no_openssl
if exist data\key.pem goto exists
if exist data\cert.pem goto exists
if not exist data goto make_data
if not exist data\ goto not_dir
fsutil reparsepoint query data >nul 2>nul
if not errorlevel 1 goto junction
goto data_ready
:make_data
mkdir data
if errorlevel 1 goto fail
:data_ready
icacls data /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F" >nul
if errorlevel 1 goto fail
openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout data\key.pem -out data\cert.pem -subj "/CN=infrapilot.local" -addext "subjectAltName=DNS:infrapilot.local,DNS:localhost,IP:127.0.0.1"
if errorlevel 1 goto openssl_fail
icacls data\key.pem /inheritance:r /grant:r "%USERNAME%:F" >nul
if errorlevel 1 goto fail
echo data\cert.pem data\key.pem
pause
exit /b 0
:no_openssl
echo openssl introuvable
pause
exit /b 1
:exists
echo data\key.pem ou data\cert.pem existe deja : refus d'ecraser.
pause
exit /b 1
:not_dir
echo data existe et n'est pas un dossier.
pause
exit /b 1
:junction
echo data est une jonction ou un lien : refus.
pause
exit /b 1
:openssl_fail
del /q data\key.pem data\cert.pem 2>nul
echo Echec openssl : fichiers partiels supprimes.
pause
exit /b 1
:fail
echo Echec.
pause
exit /b 1
