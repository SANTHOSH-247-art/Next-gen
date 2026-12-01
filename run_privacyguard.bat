help @echo off
cd /d "%~dp0"
echo Starting PrivacyGuard AI Desktop + Local Firewall Services...
".\.venv\Scripts\python.exe" main.py
pause
