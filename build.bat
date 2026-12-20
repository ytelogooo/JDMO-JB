@echo off
REM Builds jdmo_jb.prx. Needs OO_PS4_TOOLCHAIN and GOLDHEN_SDK (see BUILDING.md).
REM mbedTLS's common.h collides with GoldHEN's Common.h on Windows, so the mbedTLS sources
REM are compiled without the GoldHEN include path.
setlocal enabledelayedexpansion
if "%OO_PS4_TOOLCHAIN%"=="" ( echo [!] set OO_PS4_TOOLCHAIN first & exit /b 1 )
if "%GOLDHEN_SDK%"=="" ( echo [!] set GOLDHEN_SDK first & exit /b 1 )
set "OO=%OO_PS4_TOOLCHAIN%"
set "GH=%GOLDHEN_SDK%"
cd /d "%~dp0"
if exist build rmdir /s /q build
mkdir build

set BASE=--target=x86_64-pc-freebsd12-elf -fPIC -funwind-tables -isysroot "%OO%" -isystem "%OO%\include" -c
set CF_GH=%BASE% -I"%GH%\include" -Iplugin
set CF_MB=%BASE% -Ijdpair\mbedtls_include -Ijdpair\mbedtls_library

echo === [1/3] compiling (about 110 files, give it a minute) ===
clang %CF_GH% -o build\plugin.o plugin\plugin.c || goto fail
clang %CF_GH% -D__FINAL__=1 -D__USE_PRINTF__ -Ijdmo_npfix -o build\npfix_main.o jdmo_npfix\source\main.c || goto fail
clang %BASE% -DuECC_SUPPORTS_SHA256=1 -Ijdmo_npfix -o build\webauthn.o jdmo_npfix\webauthn.c || goto fail
clang %BASE% -DuECC_SUPPORTS_SHA256=1 -Ijdmo_npfix -o build\uECC.o jdmo_npfix\uecc\uECC.c || goto fail
clang %CF_GH% -Ijdpair\mbedtls_include -Ijdpair\source -o build\jdpair_main.o jdpair\source\main.c || goto fail
for %%f in (jdpair\source\*.c) do (
  if /I not "%%~nxf"=="main.c" (
    clang %CF_MB% -o "build\mbedtls_%%~nf.o" "%%f" || goto fail
  )
)
set obj=
for %%f in (build\*.o) do set obj=!obj! build\%%~nxf

echo === [2/3] linking ===
ld.lld -m elf_x86_64 -pie --script "%OO%\link.x" -e _init --eh-frame-hdr -L"%OO%\lib" -L"%GH%" "%GH%\build\crtprx.o" !obj! -lSceLibcInternal -lGoldHEN_Hook -lkernel -lSceSysmodule -lSceRandom -o build\jdmo_jb.elf || goto fail

echo === [3/3] creating jdmo_jb.prx ===
"%OO%\bin\windows\create-fself.exe" -in=build\jdmo_jb.elf -out=build\jdmo_jb.oelf --lib=jdmo_jb.prx --paid 0x3800000000000011 || goto fail

echo.
echo === DONE === jdmo_jb.prx
exit /b 0

:fail
echo [!] build failed
exit /b 1
