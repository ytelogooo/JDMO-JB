# Building from source

Prebuilt plugins are on the [releases page](https://github.com/ytelogooo/JDMO-JB/releases), so you
only need this if you want to change the code. build.bat is for Windows. GitHub Actions builds the
same plugin on Linux using .github/workflows/build.yml.

## Tools

Install the [OpenOrbis PS4 Toolchain](https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain/releases)
into a folder without spaces in its path, such as C:\PS4Toolchain. Install
[LLVM 10 or newer](https://github.com/llvm/llvm-project/releases) and let the installer add it to
your PATH; it provides clang, ld.lld and llvm-ar. Clone the
[GoldHEN Plugins SDK](https://github.com/GoldHEN/GoldHEN_Plugins_SDK), for example to
C:\GoldHEN_Plugins_SDK.

Then tell the scripts where the toolchain and SDK are, either permanently in the Environment
Variables dialog or in the terminal you build from:

```bat
set OO_PS4_TOOLCHAIN=C:\PS4Toolchain
set GOLDHEN_SDK=C:\GoldHEN_Plugins_SDK
```

Build the SDK once. This creates build\crtprx.o and libGoldHEN_Hook.a, which the plugins link
against:

```bat
cd %GOLDHEN_SDK%
build_static.bat
```

## Plugin

From the repository folder:

```bat
build.bat
```

It writes jdmo_jb.prx next to build.bat. Use that file, not anything inside the build folder.

plugin/ holds the entry point that GoldHEN loads and starts both parts, jdmo_npfix/ the online
sign-in and jdpair/ the phone pairing. Keep everything in the two parts static apart from their
start and stop functions: they share one binary, and a global name such as sceRandomGetRandomNumber
would replace the system function of the same name for the whole plugin. The GitHub build fails if
that happens.

## Troubleshooting

If clang, ld.lld or llvm-ar isn't recognised, LLVM isn't on your PATH yet; open a new terminal or
reinstall it with the PATH option. "set OO_PS4_TOOLCHAIN first" means the variables aren't set in
this terminal. If crtprx.o or libGoldHEN_Hook can't be found, build the SDK first or check
GOLDHEN_SDK. Paths containing spaces can also cause odd errors.
