@echo off
cd /d "%~dp0"
if not exist .venv python -m venv .venv
call .venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if not exist .env copy .env.example .env
if not exist data mkdir data
if not exist uploads mkdir uploads
if not exist backups mkdir backups
echo.
echo Local website: http://127.0.0.1:5000
echo Local OTP .env me ALLOW_CONSOLE_OTP=1 hone par terminal me dikhega.
echo Production me console OTP kabhi enable na karein.
echo.
python app.py
pause
