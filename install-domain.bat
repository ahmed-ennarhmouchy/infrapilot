@echo off
cd /d "%~dp0"
net session >nul 2>nul
if not errorlevel 1 goto admin
set "INFRAPILOT_SELF=%~f0"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "Start-Process $env:INFRAPILOT_SELF -Verb RunAs"
exit /b
:admin
set "HOSTS=%SystemRoot%\System32\drivers\etc\hosts"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "$h=$env:HOSTS; $b=[IO.File]::ReadAllBytes($h); $enc=New-Object Text.UTF8Encoding($false); $off=0; if($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF){$enc=New-Object Text.UTF8Encoding($true); $off=3} elseif($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE){$enc=[Text.Encoding]::Unicode; $off=2} elseif($b.Length -ge 2 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF){$enc=[Text.Encoding]::BigEndianUnicode; $off=2}; $text=$enc.GetString($b,$off,$b.Length-$off); $found=$false; foreach($line in ($text -split '\r?\n')){ $body=($line -split '#',2)[0].Trim(); if($body){ $p=@($body -split '\s+'); if($p.Count -gt 1 -and $p[1..($p.Count-1)] -contains 'infrapilot.local'){$found=$true} } }; if(-not $found){ if($text.Length -gt 0 -and -not $text.EndsWith([string][char]10)){$text+=[Environment]::NewLine}; $text+='127.0.0.1 infrapilot.local'+[Environment]::NewLine; [IO.File]::WriteAllBytes($h,$enc.GetPreamble()+$enc.GetBytes($text)) }"
if errorlevel 1 goto fail
ipconfig /flushdns >nul
echo http://infrapilot.local:8765
pause
exit /b 0
:fail
echo Echec de la modification du fichier hosts.
pause
exit /b 1
