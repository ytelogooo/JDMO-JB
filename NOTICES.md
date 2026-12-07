# Third-party notices

This project bundles third-party source, each under its own license:

- **mbedTLS** (`jdpair/mbedtls_include`, `jdpair/mbedtls_library`, and the mbedTLS
  `.c` files under `jdpair/source`) — © The Mbed TLS Contributors, **Apache-2.0**.
- **micro-ecc** (`jdmo_minter/uecc`) — © Ken MacKay, **BSD-2-Clause** (see `jdmo_minter/uecc/LICENSE.txt`).
- **plugin_common.h / git_ver.h** — small headers from the **GoldHEN Plugins SDK** project,
  used to build the plugins.

Build prerequisites that are **not** included (install separately):
- **OpenOrbis PS4 Toolchain** (`OO_PS4_TOOLCHAIN`)
- **GoldHEN Plugins SDK** (`GOLDHEN_SDK`), built so it has `build/crtprx.o` and `libGoldHEN_Hook`.

Only the project's own code (the `main.c` of each component, the build scripts, and the docs)
is under the repository's MIT license.
