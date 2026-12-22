@echo off
chcp 65001 >nul
start "" powershell.exe -WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -File "%~dp0monitor.ps1"
timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:25776/"
