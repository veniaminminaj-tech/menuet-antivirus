@echo off
setlocal
title Klewi Antivirus
color 0B
set "IN_WINRE=0"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\MiniNT" >nul 2>&1
if not errorlevel 1 set "IN_WINRE=1"

:menu
cls
echo.
echo  KLEWI ANTIVIRUS
echo  -----------------------------------------
echo  Choose startup mode:
echo.
echo  1. Normal Windows - Desktop antivirus
echo  2. Recovery Environment - Offline tools
echo  3. Exit
echo.
if "%IN_WINRE%"=="1" (
  echo  Current environment: Windows Recovery Environment
) else (
  echo  Current environment: Normal Windows
)
echo.
choice /C 123 /N /M "Select mode: "
if errorlevel 3 exit /b 0
if errorlevel 2 goto :recovery
if errorlevel 1 goto :normal

:normal
if "%IN_WINRE%"=="1" (
  echo.
  echo The desktop application cannot start as normal Windows from WinRE.
  echo Exit WinRE and boot Windows, then run START-KLEWI.cmd again.
  pause
  goto :menu
)
if not exist "%~dp0KlewiAntivirus.exe" (
  echo.
  echo KlewiAntivirus.exe was not found beside this launcher.
  pause
  goto :menu
)
start "" "%~dp0KlewiAntivirus.exe"
exit /b 0

:recovery
if not exist "%~dp0klewi-recovery.exe" (
  echo.
  echo klewi-recovery.exe was not found beside this launcher.
  pause
  goto :menu
)
if exist "%~dp0START-KLEWI-RECOVERY.cmd" (
  call "%~dp0START-KLEWI-RECOVERY.cmd"
) else (
  echo.
  echo Recovery launcher was not found.
  pause
)
goto :menu
