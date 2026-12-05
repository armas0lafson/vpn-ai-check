@echo off
chcp 65001 >nul
cd /d "c:\PROEKTS\vpn-ai-check"
python run_cli.py --mask-ip %*
pause
