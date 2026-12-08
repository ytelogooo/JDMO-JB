# Building from source

`jdmo_npfix.prx` and `jdmo_minter.pkg` are prebuilt on the [release](../../releases), so most people
never need this. You **do** need it to build **`jdpair.prx`**, which is build-your-own (it embeds a
TLS cert you generate — see [`jdpair/README.md`](jdpair/README.md)). The same setup builds the other
two if you'd rather compile them yourself.

Everything here is on **Windows** (what the `.bat` scripts target).

---

## 1. Install the toolchain

| Tool | Where | Notes |
|------|-------|-------|
| **OpenOrbis PS4 Toolchain** | <https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain> → **Releases** | Download the prebuilt toolchain zip and extract it somewhere with no spaces in the path, e.g. `C:\PS4Toolchain`. It provides the sysroot, `link.x`, `create-fself`, and the PKG tools. |
| **LLVM 10+** | <https://github.com/llvm/llvm-project/releases> (the `LLVM-*-win64.exe` installer) | Provides **`clang`**, **`ld.lld`**, and **`llvm-ar`**. During install, choose **"Add LLVM to the system PATH."** |
| **GoldHEN Plugins SDK** | <https://github.com/GoldHEN/GoldHEN_Plugins_SDK> | `git clone` it somewhere, e.g. `C:\GoldHEN_Plugins_SDK`. You build it once (step 3). |
| **Git for Windows** (Git Bash) | <https://git-scm.com/download/win> | Gives you **Git Bash**, which includes **`openssl`** (needed by `gen-certs.sh`) and lets the `bash` steps work. |

Quick sanity check — open a new terminal and confirm these are found:
```bat
clang --version
ld.lld --version
llvm-ar --version
```
If any says "not recognized," LLVM isn't on your PATH yet (reopen the terminal, or re-run the LLVM
installer and tick the PATH option).

---

## 2. Set two environment variables

The build scripts read these. Set them to **your** paths (System Properties → Environment Variables,
or per-terminal with `set`):

```bat
set OO_PS4_TOOLCHAIN=C:\PS4Toolchain
set GOLDHEN_SDK=C:\GoldHEN_Plugins_SDK
```

> Setting them permanently (Environment Variables dialog) means you don't have to redo it every
> terminal. If you only `set` them in a terminal, build in that same terminal.

---

## 3. Build the GoldHEN SDK (one time)

The plugin link step needs two files from the SDK — `build/crtprx.o` and `libGoldHEN_Hook.a` — which
aren't checked in; you generate them by building the SDK once:

```bat
cd %GOLDHEN_SDK%
build_static.bat
```

That produces `build\crtprx.o` and `libGoldHEN_Hook.a` in the SDK folder. You only redo this if you
update the SDK.

---

## 4. Generate the files each component needs, then build

All build scripts live next to their source; run each from its own folder.

### jdpair (build-your-own — needs a cert first)

1. **Generate your certificate** (writes `jdpair/source/certs.h` and your own CA). From the **repo
   root**, in **Git Bash**:
   ```sh
   bash certs/gen-certs.sh
   ```
2. **Build** (in a terminal with the two env vars set):
   ```bat
   cd jdpair
   build.bat        ::-> jdpair.prx
   ```
3. Install **your own** `certs/ca_cert.pem` on your phone and deploy `jdpair.prx` — see
   [`jdpair/README.md`](jdpair/README.md).

> `certs.h` is **generated**, never committed — it holds your private leaf key. If `build.bat` says
> `source\certs.h missing`, you skipped step 1.

### jdmo_npfix (optional — already prebuilt on the release)

```bat
cd jdmo_npfix
build.bat        ::-> jdmo_npfix.prx
```
No cert generation needed.

### jdmo_minter (optional — already prebuilt on the release)

```bat
cd jdmo_minter
build.bat        ::-> jdmo_minter.pkg
```
This one packages a `.pkg` using the OpenOrbis PKG tools bundled with the toolchain; the script
handles it. (The app generates its passkey on-console at runtime, so there's nothing secret to
generate at build time.)

---

## Troubleshooting

- **`clang` / `ld.lld` / `llvm-ar` not recognized** — LLVM isn't on PATH. Reopen the terminal or
  reinstall LLVM with the "Add to PATH" option.
- **`set OO_PS4_TOOLCHAIN first` / `set GOLDHEN_SDK first`** — the env vars aren't set in this
  terminal (step 2).
- **`source\certs.h missing`** (jdpair) — run `bash certs/gen-certs.sh` first (step 4).
- **`crtprx.o` / `libGoldHEN_Hook` not found at link** — you haven't built the SDK yet (step 3), or
  `GOLDHEN_SDK` points at the wrong folder.
- **`openssl: command not found`** (gen-certs.sh) — run it from **Git Bash**, not cmd/PowerShell.
- **A path has spaces** (e.g. `C:\Users\me\My Stuff\...`) — move the toolchain/SDK to a space-free
  path; the toolchain is picky about that.
