@echo off
title Protetor Corporativo - Build
echo.
echo  ============================================
echo   Compilando protetor.exe e decryptor.exe...
echo  ============================================
echo.

python --version >nul 2>&1
if errorlevel 1 ( echo Python nao encontrado. & pause & exit /b 1 )

echo [1/3] Instalando dependencias...
python -m pip install cryptography rich pyinstaller --quiet

echo [2/3] Compilando protetor.exe...
python -m PyInstaller --onefile --console --name protetor --distpath dist --workpath build_temp --specpath build_temp --clean protetor.py
if errorlevel 1 ( echo ERRO no protetor. & pause & exit /b 1 )

echo [3/3] Compilando decryptor.exe...
python -m PyInstaller --onefile --console --name decryptor --distpath dist --workpath build_temp --specpath build_temp decryptor.py
if errorlevel 1 ( echo ERRO no decryptor. & pause & exit /b 1 )

if exist build_temp rmdir /s /q build_temp

echo.
echo  ============================================
echo   Pronto!
echo   dist\protetor.exe  - distribua com publica.pem
echo   dist\decryptor.exe - apenas para responsaveis autorizados (com privada.pem)
echo  ============================================
echo.
echo  PASSO SEGUINTE:
echo    1. Execute: python gerar_chaves.py
echo    2. Copie publica.pem  para a pasta do protetor.exe
echo    3. Copie privada.pem  para a pasta do decryptor.exe (local seguro)
echo.
pause
