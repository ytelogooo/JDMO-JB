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

- A jailbroken PS4 with **GoldHEN** (for running the plugins).
- **OpenOrbis PS4 Toolchain** — set `OO_PS4_TOOLCHAIN`.
- **GoldHEN Plugins SDK** (built) — set `GOLDHEN_SDK` (needs `build/crtprx.o` + `libGoldHEN_Hook`).
- `clang` + `ld.lld` on PATH. `openssl` (Git Bash on Windows) for the cert step.

## Build

```sh
# 1) pairing plugin's TLS cert (also writes the CA to install on your phone)
bash certs/gen-certs.sh

# 2) each component (Windows; run in its folder)
cd jdpair       && build.bat   ::-> jdpair.prx
cd jdmo_npfix   && build.bat   ::-> jdmo_npfix.prx
cd jdmo_minter  && build.bat   ::-> IV0000-JDMO00100_00-JDMOMINTER000100.pkg
```

Install per **[docs/TUTORIAL.md](docs/TUTORIAL.md)**. Prebuilt binaries are attached to
[Releases](../../releases).

## Credits

Pairing redirect, npfix, and minter by the JDMO-JB contributors. JDMO server & base setup by the
JDMO community (`c0llydoll.com`). Bundled third-party code: see [NOTICES.md](NOTICES.md).

## License

MIT (project code) — see [LICENSE](LICENSE). Bundled mbedTLS and micro-ecc keep their own licenses.
