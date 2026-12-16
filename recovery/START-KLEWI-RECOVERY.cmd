@echo off
setlocal
title Klewi Antivirus - Windows Recovery Environment
color 0B
echo.
echo  Klewi Antivirus - Offline Recovery Scanner
echo  ------------------------------------------
echo  This mode scans Windows volumes from WinRE.
echo  It does not delete or modify files.
echo.
echo  IMPORTANT: Drive letters may be different in recovery mode.
echo  To identify volumes, run: diskpart
echo  Then type: list volume
echo  Then type: exit
echo.
set /p TARGET=Enter Windows volume letter (example D): 
if "%TARGET%"=="" goto :bad
set "TARGET=%TARGET:~0,1%:"
if not exist "%TARGET%\NUL" goto :bad
echo.
echo Scanning %TARGET% ...
"%~dp0klewi-recovery.exe" "%TARGET%\." --report "%~dp0klewi-recovery-report.json"
echo.
echo Report path: %~dp0klewi-recovery-report.json
echo Copy this report and review findings in normal Windows.
pause
exit /b 0
:bad
echo Invalid or inaccessible drive. Check the drive letter using diskpart and list volume.
pause
exit /b 2
