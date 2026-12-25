@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ================================================================
echo   SymPad 初回セットアップ（PC側・必要な部品の自動インストール）
echo ================================================================
echo.

if not exist "%~dp0requirements.txt" (
  echo [エラー] requirements.txt が見つかりません。
  echo ZIPファイルを右クリックして「すべて展開」してから実行してください。
  echo.
  pause
  exit /b 1
)

set "PY_CMD="
where python >nul 2>nul
if %errorlevel%==0 (
  set "PY_CMD=python"
) else (
  where py >nul 2>nul
  if %errorlevel%==0 (
    set "PY_CMD=py -3"
  )
)

if "%PY_CMD%"=="" (
  echo [エラー] Python が見つかりませんでした。
  echo 先に事前ソフト「Python（3.10以降）」をインストールしてください。
  echo ※インストール画面下の「Add python.exe to PATH」にチェックが必要です。
  echo.
  pause
  exit /b 1
)

echo 使用するPython: %PY_CMD%
echo 必要な部品をインストールしています...
echo.
%PY_CMD% -m pip install -r requirements.txt

if %errorlevel%==0 (
  echo.
  echo ================================================================
  echo   セットアップが完了しました！この画面を閉じてOKです。
  echo ================================================================
) else (
  echo.
  echo ================================================================
  echo   [エラー] インストールに失敗しました。
  echo   インターネット接続と、Python 3.10以降が入っているか確認してください。
  echo ================================================================
)
echo.
pause
endlocal
