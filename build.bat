@echo off
setlocal
title CriptoVault - Build

echo.
echo  ============================================
echo   CriptoVault - Compilando executavel...
echo  ============================================
echo.

:: Verifica Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERRO] Python nao encontrado. Instale em https://python.org
    pause
    exit /b 1
)

echo [1/3] Instalando dependencias...
python -m pip install --upgrade pip --quiet
python -m pip install cryptography rich pyinstaller --quiet
if errorlevel 1 (
    echo [ERRO] Falha ao instalar dependencias.
    pause
    exit /b 1
)

echo [2/3] Compilando com PyInstaller...
python -m PyInstaller ^
    --onefile ^
    --console ^
    --name cripto_vault ^
    --distpath dist ^
    --workpath build_temp ^
    --specpath build_temp ^
    --clean ^
    cripto_vault.py

if errorlevel 1 (
    echo [ERRO] Falha na compilacao. Veja os erros acima.
    pause
    exit /b 1
)

echo [3/3] Limpando temporarios...
if exist build_temp rmdir /s /q build_temp

echo.
echo  ============================================
echo   Executavel gerado em: dist\cripto_vault.exe
echo  ============================================
echo.
echo  Como usar:
echo    dist\cripto_vault.exe gerar-chave
echo    dist\cripto_vault.exe criptografar .\minha_pasta --apagar
echo    dist\cripto_vault.exe descriptografar .\minha_pasta --saida .\restaurado
echo    dist\cripto_vault.exe verificar .\minha_pasta
echo    dist\cripto_vault.exe info arquivo.vault
echo.
pause
