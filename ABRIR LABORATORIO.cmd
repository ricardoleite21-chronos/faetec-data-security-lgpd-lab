@echo off
setlocal
cd /d "%~dp0"
title Data Privacy Security Command Center - Laboratorio local
echo Este laboratorio usa apenas dados sinteticos. Nao importe dados reais.
echo.
if not exist ".venv\Scripts\python.exe" (
    where py >nul 2>nul
    if errorlevel 1 (
        echo Python Launcher nao encontrado. Instale Python 3.12 em python.org.
        if /I not "%~1"=="--check" pause
        exit /b 1
    )
    py -3.12 -m venv .venv
    if errorlevel 1 goto :fail
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto :fail
if /I "%~1"=="--check" (
    ".venv\Scripts\python.exe" -m unittest discover -s tests -v
    if errorlevel 1 exit /b 1
    exit /b 0
)
if not exist ".runtime\accounts.json" (
    ".venv\Scripts\python.exe" -m privacy_lab init
    if errorlevel 1 goto :fail
    echo.
    echo Anote somente para uso local as credenciais criadas acima.
    pause
)
echo.
echo Abra http://127.0.0.1:8000 no navegador. Use uma das credenciais criadas no init.
echo Pressione Ctrl+C para encerrar o servidor.
".venv\Scripts\python.exe" -m privacy_lab serve
if errorlevel 1 goto :fail
exit /b 0
:fail
echo Falha durante a preparacao. Confira a mensagem acima. Nao apague a pasta .runtime.
if /I not "%~1"=="--check" pause
exit /b 1
