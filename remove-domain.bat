@echo off
cd /d "%~dp0"
net session >nul 2>nul
if not errorlevel 1 goto admin
set "INFRAPILOT_SELF=%~f0"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "Start-Process $env:INFRAPILOT_SELF -Verb RunAs"
exit /b
:admin
set "HOSTS=%SystemRoot%\System32\drivers\etc\hosts"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "$h=$env:HOSTS; $b=[IO.File]::ReadAllBytes($h); $enc=New-Object Text.UTF8Encoding($false); $off=0; if($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF){$enc=New-Object Text.UTF8Encoding($true); $off=3} elseif($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE){$enc=[Text.Encoding]::Unicode; $off=2} elseif($b.Length -ge 2 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF){$enc=[Text.Encoding]::BigEndianUnicode; $off=2}; $text=$enc.GetString($b,$off,$b.Length-$off); $nl=if($text -match '\r\n'){[Environment]::NewLine}else{[string][char]10}; $trailing=$text.EndsWith([string][char]10); $lines=@($text -split '\r?\n'); if($trailing -and $lines.Count -gt 1){$lines=@($lines[0..($lines.Count-2)])}; $out=@(); foreach($line in $lines){ $idx=$line.IndexOf('#'); $body=$line; $comment=''; if($idx -ge 0){$body=$line.Substring(0,$idx); $comment=$line.Substring($idx)}; $p=@($body.Trim() -split '\s+' | Where-Object {$_}); $drop=$false; $keep=$line; if($p.Count -gt 1 -and $p[1..($p.Count-1)] -contains 'infrapilot.local'){ $rest=@($p[1..($p.Count-1)] | Where-Object {$_ -ine 'infrapilot.local'}); if($rest.Count -eq 0){$drop=$true} else{$keep=$p[0]+' '+($rest -join ' '); if($comment){$keep+=' '+$comment}} }; if(-not $drop){$out+=$keep} }; $new=$out -join $nl; if($trailing -and $out.Count -gt 0){$new+=$nl}; [IO.File]::WriteAllBytes($h,$enc.GetPreamble()+$enc.GetBytes($new))"
if errorlevel 1 goto fail
ipconfig /flushdns >nul
echo OK
pause
exit /b 0
:fail
echo Echec de la modification du fichier hosts.
pause
exit /b 1
