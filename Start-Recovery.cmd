@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%SystemRoot%\System32" || exit /b 1
chcp 65001 >nul
title v2rayN - Network recovery
py.exe -3 -E -s -B -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>&1
if not errorlevel 1 goto launcher
python.exe -E -s -B -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>&1
if errorlevel 1 goto missing
python.exe -E -s -B "%~dp0v2rayn_recovery.py"
goto done

:launcher
py.exe -3 -E -s -B "%~dp0v2rayn_recovery.py"
goto done

:missing
echo 需要 Python 3.10 或更高版本。请先完整解压工具包。
pause
exit /b 2

:done
set "rc=%errorlevel%"
pause
exit /b %rc%
