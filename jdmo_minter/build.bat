@echo off
REM ===========================================================================
REM  jdmo_minter - self-contained OpenOrbis build (Windows)
REM  Run this from the jdmo_minter folder. Produces an installable .pkg.
REM  Needs: clang + ld.lld in PATH (same as your GoldHEN plugin build) and the
REM  OpenOrbis toolchain. Folder must also contain: main.c, sce_sys\ , sce_module\
REM ===========================================================================
SETLOCAL EnableDelayedExpansion

REM -- PkgTool.Core.exe targets .NET Core 3.0 (EOL). Let it run on whatever
REM    newer .NET runtime is installed instead of requiring 3.0 to be present. --
set "DOTNET_ROLL_FORWARD=LatestMajor"

REM -- point this at your toolchain if the env var isn't already set --
if "%OO_PS4_TOOLCHAIN%"=="" set "OO_PS4_TOOLCHAIN=C:\Users\Castro\Desktop\PS4Toolchain"
set "BIN=%OO_PS4_TOOLCHAIN%\bin\windows"

REM -- package info (stable release identity: one app, one icon) --
set "PKG_TITLE=JDMO Minter"
set "PKG_VERSION=1.00"
set "PKG_TITLE_ID=JDMO00100"
set "PKG_CONTENT_ID=IV0000-JDMO00100_00-JDMOMINTER000100"
set "libraries=-lc -lkernel -lSceNet -lSceSsl -lSceHttp -lSceSysmodule -lSceSystemService -lSceRandom"

REM --- clean stale artifacts so a new version number can never ride on an old eboot ---
if exist build rmdir /s /q build
mkdir build
if exist eboot.bin del /q eboot.bin
if exist pkg.gp4 del /q pkg.gp4
if exist "%PKG_CONTENT_ID%.pkg" del /q "%PKG_CONTENT_ID%.pkg"

REM uECC needs its built-in SHA-256 for the WebAuthn signing/hashing.
set "CDEFS=-DuECC_SUPPORTS_SHA256=1"

echo [+] Compiling...
for %%f in (*.c) do (
    clang --target=x86_64-pc-freebsd12-elf -fPIC -funwind-tables %CDEFS% -I"%OO_PS4_TOOLCHAIN%\include" -I"%OO_PS4_TOOLCHAIN%\include\c++\v1" -c -o "build\%%~nf.o" "%%~nf.c"
    if errorlevel 1 goto :fail
)

echo [+] Compiling uecc...
clang --target=x86_64-pc-freebsd12-elf -fPIC -funwind-tables %CDEFS% -I"%OO_PS4_TOOLCHAIN%\include" -I"%OO_PS4_TOOLCHAIN%\include\c++\v1" -c -o "build\uECC.o" "uecc\uECC.c"
if errorlevel 1 goto :fail

set "obj_files="
for %%f in (build\*.o) do set "obj_files=!obj_files! build\%%~nxf"

echo [+] Linking...
ld.lld -m elf_x86_64 -pie --script "%OO_PS4_TOOLCHAIN%\link.x" --eh-frame-hdr -o "build\jdmo_minter.elf" "-L%OO_PS4_TOOLCHAIN%\lib" %libraries% "%OO_PS4_TOOLCHAIN%\lib\crt1.o" !obj_files!
if errorlevel 1 goto :fail

echo [+] Creating eboot.bin...
"%BIN%\create-fself.exe" -in "build\jdmo_minter.elf" --out "build\jdmo_minter.oelf" --eboot "eboot.bin" --paid 0x3800000000000011
if errorlevel 1 goto :fail

echo [+] Building param.sfo...
"%BIN%\PkgTool.Core.exe" sfo_new sce_sys\param.sfo
"%BIN%\PkgTool.Core.exe" sfo_setentry sce_sys\param.sfo APP_TYPE --type Integer --maxsize 4 --value 1
"%BIN%\PkgTool.Core.exe" sfo_setentry sce_sys\param.sfo APP_VER --type Utf8 --maxsize 8 --value "%PKG_VERSION%"
"%BIN%\PkgTool.Core.exe" sfo_setentry sce_sys\param.sfo ATTRIBUTE --type Integer --maxsize 4 --value 0
"%BIN%\PkgTool.Core.exe" sfo_setentry sce_sys\param.sfo CATEGORY --type Utf8 --maxsize 4 --value "gd"
"%BIN%\PkgTool.Core.exe" sfo_setentry sce_sys\param.sfo CONTENT_ID --type Utf8 --maxsize 48 --value "%PKG_CONTENT_ID%"
"%BIN%\PkgTool.Core.exe" sfo_setentry sce_sys\param.sfo DOWNLOAD_DATA_SIZE --type Integer --maxsize 4 --value 0
"%BIN%\PkgTool.Core.exe" sfo_setentry sce_sys\param.sfo SYSTEM_VER --type Integer --maxsize 4 --value 0
"%BIN%\PkgTool.Core.exe" sfo_setentry sce_sys\param.sfo TITLE --type Utf8 --maxsize 128 --value "%PKG_TITLE%"
"%BIN%\PkgTool.Core.exe" sfo_setentry sce_sys\param.sfo TITLE_ID --type Utf8 --maxsize 12 --value "%PKG_TITLE_ID%"
"%BIN%\PkgTool.Core.exe" sfo_setentry sce_sys\param.sfo VERSION --type Utf8 --maxsize 8 --value "%PKG_VERSION%"

echo [+] Collecting modules...
set "module_files="
for %%f in (sce_module\*) do set "module_files=!module_files! sce_module/%%~nxf"

echo [+] Creating gp4 + pkg...
"%BIN%\create-gp4.exe" -out pkg.gp4 --content-id=%PKG_CONTENT_ID% --files "eboot.bin sce_sys/about/right.sprx sce_sys/param.sfo sce_sys/icon0.png !module_files!"
if errorlevel 1 goto :fail
"%BIN%\PkgTool.Core.exe" pkg_build pkg.gp4 .
if errorlevel 1 goto :fail

echo.
echo [+] DONE - look for the .pkg in this folder. Install it on the PS4.
goto :eof

:fail
echo.
echo [!] BUILD FAILED - see the error above and send it over.
