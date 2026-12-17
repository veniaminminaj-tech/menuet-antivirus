@echo off
setlocal
title Klewi Antivirus - Windows Recovery Environment
color 0B
:menu
cls
echo.
echo  Klewi Antivirus - Windows Recovery Environment
echo  -----------------------------------------------
echo  1. Offline scan a Windows volume
echo  2. View running processes (read-only)
echo  3. Exit
echo.
echo  Drive letters may differ in WinRE. Use diskpart and list volume.
echo.
choice /C 123 /N /M "Select an option: "
if errorlevel 3 exit /b 0
if errorlevel 2 goto :processes
if errorlevel 1 goto :scan
:scan
set /p TARGET=Enter Windows volume letter (example D): 
if "%TARGET%"=="" goto :bad
set "TARGET=%TARGET:~0,1%:"
if not exist "%TARGET%\NUL" goto :bad
echo.
echo Scanning %TARGET% ...
"%~dp0klewi-recovery.exe" "%TARGET%\." --report "%~dp0klewi-recovery-report.json"
echo.
echo Report path: %~dp0klewi-recovery-report.json
pause
goto :menu
:processes
echo.
"%~dp0klewi-recovery.exe" --processes
echo.
pause
goto :menu
:bad
echo Invalid or inaccessible drive. Check diskpart and list volume.
pause
goto :menu
