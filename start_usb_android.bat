@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ================================================================
echo   SymPad Android USB有線・超低遅延サーバー（127.0.0.1限定）
echo   ブラウザ版(8765) / ネイティブアプリ版(8766) 両対応
echo ================================================================
if exist "%~dp0adb.exe" (
  "%~dp0adb.exe" reverse tcp:8765 tcp:8765
  "%~dp0adb.exe" reverse tcp:8766 tcp:8766
) else (
  where adb >nul 2>nul
  if %errorlevel%==0 (
    adb reverse tcp:8765 tcp:8765
    adb reverse tcp:8766 tcp:8766
  ) else (
    echo [情報] adbが見つかりません。Platform Toolsのadb.exeをこのフォルダに置くか、
    echo        Wi-Fi接続する場合は `python server.py` を直接実行してください。
  )
)
python server.py --usb-only
pause
