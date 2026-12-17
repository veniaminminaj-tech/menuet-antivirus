@echo off
setlocal
title Klewi Антивирус — среда восстановления Windows
color 0B
:menu
cls
echo.
echo  Klewi Антивирус — среда восстановления Windows
echo  -----------------------------------------------
echo  1. Проверить том Windows автономно
echo  2. Показать работающие процессы (только чтение)
echo  3. Exit
echo.
echo  Буквы дисков в WinRE могут отличаться. Используйте diskpart и list volume.
echo.
choice /C 123 /N /M "Выберите действие: "
if errorlevel 3 exit /b 0
if errorlevel 2 goto :processes
if errorlevel 1 goto :scan
:scan
set /p TARGET=Введите букву тома Windows (например, D): 
if "%TARGET%"=="" goto :bad
set "TARGET=%TARGET:~0,1%:"
if not exist "%TARGET%\NUL" goto :bad
echo.
echo Проверка %TARGET% ...
"%~dp0klewi-recovery.exe" "%TARGET%\." --report "%~dp0klewi-recovery-report.json"
echo.
echo Путь к отчёту: %~dp0klewi-recovery-report.json
pause
goto :menu
:processes
echo.
"%~dp0klewi-recovery.exe" --processes
echo.
pause
goto :menu
:bad
echo Недопустимый или недоступный диск. Проверьте diskpart и list volume.
pause
goto :menu
