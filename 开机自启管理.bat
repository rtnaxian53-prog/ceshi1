@echo off
chcp 65001 >nul
set "STARTUP_DIR=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
set "LNK_PATH=%STARTUP_DIR%\NetApiMonitor.lnk"
set "TARGET=%~dp0monitor.ps1"

if exist "%LNK_PATH%" (
    del "%LNK_PATH%"
    echo 已取消开机自启。
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('%LNK_PATH%'); $s.TargetPath = 'powershell.exe'; $s.Arguments = '-WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -File \"%TARGET%\"'; $s.WorkingDirectory = '%~dp0'; $s.WindowStyle = 7; $s.Save()"
    echo 已开启开机自启！
)
pause
