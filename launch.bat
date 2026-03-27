@echo off
title PRIVACY SHIELD v2.0 — NEATLABS
color 0B

:: CRITICAL: always run from the folder this .bat file lives in
cd /d "%~dp0"

echo.
echo  ============================================================
echo   PRIVACY SHIELD(TM) v2.0  ^|  NEATLABS(TM)
echo   AI-Powered Personal Privacy Firewall
echo  ============================================================
echo.

:: Check not running from inside ZIP
echo %~dp0 | findstr /i "Temp" >nul
if %errorlevel% equ 0 (
    echo  [!] STOP - You are running this from inside the ZIP file.
    echo  [!] Right-click the ZIP ^> Extract All... ^> then run launch.bat from the extracted folder.
    pause & exit
)

if not exist "%~dp0main.py" (
    echo  [!] ERROR: main.py not found. Extract the full ZIP first.
    pause & exit
)

python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Python not found. Install Python 3.10+ from https://python.org
    echo          Check "Add Python to PATH" during install.
    pause & exit
)

echo  [*] Installing / verifying dependencies...
pip install customtkinter psutil requests Pillow "openai==0.28" pyperclip dnspython packaging --quiet

echo  [*] Launching PRIVACY SHIELD v2.0...
echo.
python "%~dp0main.py"

if %errorlevel% neq 0 (
    echo.
    echo  [ERROR] Launch failed. See error above.
    pause
)
