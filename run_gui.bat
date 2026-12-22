@echo off
chcp 65001 >nul
cd /d "%~dp0"
where python >nul 2>nul
if %errorlevel%==0 (
    python -m cjt188 gui %*
) else (
    py -3 -m cjt188 gui %*
)
if errorlevel 1 pause