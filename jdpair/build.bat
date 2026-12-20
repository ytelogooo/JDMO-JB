@echo off
REM Builds jdpair.prx. Needs OO_PS4_TOOLCHAIN and GOLDHEN_SDK (see BUILDING.md).
REM mbedTLS's common.h collides with GoldHEN's Common.h on Windows, so only main.c
REM gets the GoldHEN include path.
setlocal enabledelayedexpansion
if "%OO_PS4_TOOLCHAIN%"=="" ( echo [!] set OO_PS4_TOOLCHAIN first & exit /b 1 )
if "%GOLDHEN_SDK%"=="" ( echo [!] set GOLDHEN_SDK first & exit /b 1 )
set "OO=%OO_PS4_TOOLCHAIN%"
set "GH=%GOLDHEN_SDK%"
if exist build rmdir /s /q build
mkdir build

set BASE=--target=x86_64-pc-freebsd12-elf -fPIC -funwind-tables -isysroot "%OO%" -isystem "%OO%\include" -c
set CF_MB=%BASE% -Imbedtls_include -Imbedtls_library
set CF_MAIN=%BASE% -I"%GH%\include" -I. -Imbedtls_include -Isource

echo === [1/3] compiling (~108 files, give it a minute) ===
for %%f in (source\*.c) do (
  if /I "%%~nxf"=="main.c" (
    clang %CF_MAIN% -o "build\%%~nf.o" "%%f" || ( echo [!] compile failed: %%f & exit /b 1 )
  ) else (
    clang %CF_MB% -o "build\%%~nf.o" "%%f" || ( echo [!] compile failed: %%f & exit /b 1 )
  )
)
set obj=
for %%f in (build\*.o) do set obj=!obj! build\%%~nxf

echo === [2/3] linking .prx ===
ld.lld -m elf_x86_64 -pie --script "%OO%\link.x" -e _init --eh-frame-hdr -L"%OO%\lib" -L"%GH%" "%GH%\build\crtprx.o" !obj! -lSceLibcInternal -lGoldHEN_Hook -lkernel -lSceSysmodule -lSceRandom -o "build\jdpair.elf" || ( echo [!] link failed & exit /b 1 )

echo === [3/3] create .prx ===
"%OO%\bin\windows\create-fself.exe" -in="build\jdpair.elf" -out="build\jdpair.oelf" --lib=jdpair.prx --paid 0x3800000000000011 || ( echo [!] fself failed & exit /b 1 )

echo.
echo === DONE === jdpair.prx
dir jdpair.prx | find ".prx"
endlocal
