@echo off
rem ZT9612-WPA2E uninstall launcher. No self-elevation: if not elevated, show message and pause.
net session >nul 2>&1 || (echo Run this file as Administrator: right-click -^> Run as administrator & pause & exit /b 1)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Uninstall-ZT9612-WPA2E.ps1" %*
pause
