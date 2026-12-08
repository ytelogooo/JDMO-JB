# JDMO-JB

On-console tooling to play **Just Dance 2021** online via **JDMO** on a jailbroken PS4 —
including pairing the **official Just Dance Controller** phone app (iOS/Android) to score,
with **no PC** in the loop.

> This is interoperability / game-preservation homebrew for a community server (JDMO,
> `c0llydoll.com`) that replaces Ubisoft's discontinued online service. It runs on your own
> console, on your own network. It does not bypass any paid content or DRM.

## Components

| Folder | Builds | What it does |
| --- | --- | --- |
| [`jdmo_npfix/`](jdmo_npfix) | `jdmo_npfix.prx` | GoldHEN plugin — clears the PSN/online error and lets the game reach JDMO |
| [`jdmo_minter/`](jdmo_minter) | `jdmo_minter.pkg` | Home-screen app — logs the console into JDMO and mints its session ticket |
| [`jdpair/`](jdpair) | `jdpair.prx` | GoldHEN plugin — on-console redirect so the phone app pairs to this console |

Full end-user walkthrough: **[docs/TUTORIAL.md](docs/TUTORIAL.md)** (from a PSN-errored game to phone scoring).

## How the pairing plugin works

Loaded into the Just Dance process by GoldHEN, `jdpair` escalates with GoldHEN's jailbreak to
bind ports 53/443, then drops privileges. A tiny DNS server points `prod.just-dance.com` at the
console; a TLS server (mbedTLS) presents a cert the phone trusts and proxies `/sessions/*` to
JDMO, rewriting the returned `pairingUrl` to this console's IP. The phone then connects to the
game's own `:8080` scoring socket. Status is logged to `/data/jdpair.log`.

## Build prerequisites

Where to download each tool and the one-time GoldHEN SDK build are in
**[BUILDING.md](BUILDING.md)**. In short:

- A jailbroken PS4 with **GoldHEN** (for running the plugins).
- **[OpenOrbis PS4 Toolchain](https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain)** — set `OO_PS4_TOOLCHAIN`.
- **[LLVM 10+](https://github.com/llvm/llvm-project/releases)** — `clang`, `ld.lld`, `llvm-ar` on PATH.
- **[GoldHEN Plugins SDK](https://github.com/GoldHEN/GoldHEN_Plugins_SDK)** — built once with
  `build_static.bat`; set `GOLDHEN_SDK` (produces `build/crtprx.o` + `libGoldHEN_Hook.a`).
- **openssl** via **Git Bash** (Git for Windows) for the cert step.

## Build

`jdmo_npfix.prx` and `jdmo_minter.pkg` are **prebuilt** on [Releases](../../releases).
**`jdpair.prx` is build-your-own** — it embeds a TLS cert you generate, so don't ship or reuse
someone else's. Full steps in **[BUILDING.md](BUILDING.md)**; the short version (Windows, env vars set):

```sh
# jdpair — generate YOUR cert first (Git Bash), then build
bash certs/gen-certs.sh            # writes jdpair/source/certs.h + your own certs/ca_cert.pem
cd jdpair       && build.bat       # -> jdpair.prx   (install YOUR certs/ca_cert.pem on your phone)

# optional: build the two prebuilt ones yourself
cd jdmo_npfix   && build.bat       # -> jdmo_npfix.prx
cd jdmo_minter  && build.bat       # -> jdmo_minter.pkg
```

Install per **[docs/TUTORIAL.md](docs/TUTORIAL.md)**.

## Credits

Pairing redirect, npfix, and minter by the JDMO-JB contributors. JDMO server & base setup by the
JDMO community (`c0llydoll.com`). Bundled third-party code: see [NOTICES.md](NOTICES.md).

## License

MIT (project code) — see [LICENSE](LICENSE). Bundled mbedTLS and micro-ecc keep their own licenses.
