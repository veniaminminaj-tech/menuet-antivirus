@echo off
setlocal
title Klewi Антивирус
color 0B
set "IN_WINRE=0"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\MiniNT" >nul 2>&1
if not errorlevel 1 set "IN_WINRE=1"

:menu
cls
echo.
echo  KLEWI ANTIVIRUS
echo  -----------------------------------------
echo  Выберите режим запуска:
echo.
echo  1. Обычная Windows — антивирус с интерфейсом
echo  2. Среда восстановления — автономные инструменты
echo  3. Выход
echo.
if "%IN_WINRE%"=="1" (
  echo  Текущая среда: среда восстановления Windows
) else (
  echo  Текущая среда: обычная Windows
)
echo.
choice /C 123 /N /M "Выберите режим: "
if errorlevel 3 exit /b 0
if errorlevel 2 goto :recovery
if errorlevel 1 goto :normal

:normal
if "%IN_WINRE%"=="1" (
  echo.
  echo Графический интерфейс нельзя запустить как обычную Windows из WinRE.
  echo Выйдите из WinRE и загрузите обычную Windows, затем запустите START-KLEWI.cmd снова.
  pause
  goto :menu
)
if not exist "%~dp0KlewiAntivirus.exe" (
  echo.
  echo Рядом с этим файлом не найден KlewiAntivirus.exe.
  pause
  goto :menu
)
start "" "%~dp0KlewiAntivirus.exe"
exit /b 0

:recovery
if not exist "%~dp0klewi-recovery.exe" (
  echo.
  echo Рядом с этим файлом не найден klewi-recovery.exe.
  pause
  goto :menu
)
if exist "%~dp0START-KLEWI-RECOVERY.cmd" (
  call "%~dp0START-KLEWI-RECOVERY.cmd"
) else (
  echo.
  echo Файл запуска средств восстановления не найден.
  pause
)
goto :menu
