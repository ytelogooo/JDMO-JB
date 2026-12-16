@echo off
REM Build jdmo_npfix.prx (GoldHEN plugin). Needs:
REM   set OO_PS4_TOOLCHAIN=C:\path\to\PS4Toolchain
REM   set GOLDHEN_SDK=C:\path\to\GoldHEN_Plugins_SDK   (built: has build\crtprx.o and libGoldHEN_Hook)
setlocal enabledelayedexpansion
if "%OO_PS4_TOOLCHAIN%"=="" ( echo [!] set OO_PS4_TOOLCHAIN first & exit /b 1 )
if "%GOLDHEN_SDK%"=="" ( echo [!] set GOLDHEN_SDK first & exit /b 1 )
set "OO=%OO_PS4_TOOLCHAIN%"
set "GH=%GOLDHEN_SDK%"
if exist build rmdir /s /q build
mkdir build
set "CDEFS=-DuECC_SUPPORTS_SHA256=1"
clang --target=x86_64-pc-freebsd12-elf -fPIC -funwind-tables -D__FINAL__=1 -D__USE_PRINTF__ -isysroot "%OO%" -isystem "%OO%\include" -I"%GH%\include" -I. -c -o build\main.o source\main.c || ( echo [!] compile failed: main.c & exit /b 1 )
clang --target=x86_64-pc-freebsd12-elf -fPIC -funwind-tables %CDEFS% -isysroot "%OO%" -isystem "%OO%\include" -I. -c -o build\webauthn.o webauthn.c || ( echo [!] compile failed: webauthn.c & exit /b 1 )
clang --target=x86_64-pc-freebsd12-elf -fPIC -funwind-tables %CDEFS% -isysroot "%OO%" -isystem "%OO%\include" -I. -c -o build\uECC.o uecc\uECC.c || ( echo [!] compile failed: uECC.c & exit /b 1 )
ld.lld -m elf_x86_64 -pie --script "%OO%\link.x" -e _init --eh-frame-hdr -L"%OO%\lib" -L"%GH%" "%GH%\build\crtprx.o" build\main.o build\webauthn.o build\uECC.o -lSceLibcInternal -lGoldHEN_Hook -lkernel -lSceSysmodule -o build\jdmo_npfix.elf || ( echo [!] link failed & exit /b 1 )
"%OO%\bin\windows\create-fself.exe" -in="build\jdmo_npfix.elf" -out="build\jdmo_npfix.oelf" --lib=jdmo_npfix.prx --paid 0x3800000000000011 || ( echo [!] fself failed & exit /b 1 )
echo === DONE === jdmo_npfix.prx
endlocal
