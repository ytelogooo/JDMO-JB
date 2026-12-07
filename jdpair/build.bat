@echo off
REM ===========================================================================
REM  jdpair - GoldHEN plugin (on-console JD Controller pairing redirect)
REM  Built the same way as jdmo_npfix. Needs:
REM    set OO_PS4_TOOLCHAIN=C:\Users\Castro\Desktop\PS4Toolchain
REM    set GOLDHEN_SDK=<the GoldHEN SDK folder you build jdmo_npfix with>
REM  Output: jdpair.prx
REM
REM  NOTE: mbedTLS has its own "common.h". GoldHEN's SDK has "Common.h". On
REM  case-insensitive Windows those collide, so mbedTLS files are compiled
REM  WITHOUT the GoldHEN include path, and only main.c gets it.
REM ===========================================================================
setlocal enabledelayedexpansion
if "%OO_PS4_TOOLCHAIN%"=="" ( echo [!] set OO_PS4_TOOLCHAIN first & exit /b 1 )
if "%GOLDHEN_SDK%"=="" ( echo [!] set GOLDHEN_SDK first ^(same one jdmo_npfix uses^) & exit /b 1 )
set "OO=%OO_PS4_TOOLCHAIN%"
set "GH=%GOLDHEN_SDK%"
if not exist "source\certs.h" ( echo [!] source\certs.h missing - run:  bash certs\gen-certs.sh  ^(Git Bash^) first & exit /b 1 )
if exist build rmdir /s /q build
mkdir build

set BASE=--target=x86_64-pc-freebsd12-elf -fPIC -funwind-tables -isysroot "%OO%" -isystem "%OO%\include" -c
REM mbedTLS files: mbedTLS headers ONLY (no GoldHEN include path -> correct common.h)
set CF_MB=%BASE% -Imbedtls_include -Imbedtls_library
REM main.c: GoldHEN + bundled headers + mbedTLS PUBLIC headers + source (certs.h). NO mbedtls_library.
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
