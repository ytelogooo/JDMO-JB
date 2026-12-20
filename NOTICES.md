# Third-party notices

This project includes third-party code under its own licenses:

- mbedTLS (jdpair/mbedtls_include, jdpair/mbedtls_library and the mbedTLS sources in jdpair/source),
  © The Mbed TLS Contributors, Apache-2.0
- micro-ecc (jdmo_npfix/uecc), © Ken MacKay, BSD-2-Clause, see jdmo_npfix/uecc/LICENSE.txt
- The Mozilla root certificate bundle (jdpair/source/ca_bundle.h, public certificates only, via
  [certifi](https://github.com/certifi/python-certifi)), MPL-2.0
- plugin/plugin_common.h and plugin/git_ver.h, small headers from the GoldHEN Plugins SDK

The jdpair setup page shows the Just Dance Melody Online logo (jdpair/source/logo_png.h), which
belongs to its owners and is not covered by this repository's license. The page also loads Ubisoft
Sans and Mark Pro Bold from OnlineWebFonts (onlinewebfonts.com), which lists them under CC BY 4.0. No font files are
included in this repository.

The OpenOrbis PS4 Toolchain and the GoldHEN Plugins SDK are needed to build but are not included.

Everything else, except the logo above, including plugin.c, both main.c files, webauthn.c, the
build script and the docs, is under the repository's MIT license.
