# jdpair

A GoldHEN plugin that lets the official Just Dance Controller app pair with Just Dance 2021 on JDMO.

The phone app looks up prod.just-dance.com and asks it for the console's pairing details. jdpair
answers that on the local network. A DNS server on port 53 resolves prod.just-dance.com to the
console, forwards everything else, and only answers devices on the LAN. An HTTPS server on port 443
relays the pairing request to JDMO over TLS, verified against the bundled Mozilla root certificates,
and points the reply's pairingUrl at the console. After that the phone talks directly to the game's
own scoring socket. A small web page on port 80 offers the certificate download and the in-game name
form.

On first run the plugin generates a certificate authority and a prod.just-dance.com certificate on
the console. No key ships in the .prx, so the prebuilt release is safe to share, and the private keys
never leave /data. The CA carries a critical name constraint for just-dance.com, so a phone that
trusts it only trusts it for Just Dance pairing. To start over, delete /data/jdpair_* and launch the
game, then install the new certificate on the phone.

The setup page loads Ubisoft Sans and Mark Pro Bold from OnlineWebFonts (onlinewebfonts.com) and falls back to the
phone's system font when that site can't be reached.

Requests and replies are rewritten in bounded buffers and oversized input is rejected. The web page
only accepts requests addressed to the console's IP, which blocks DNS rebinding, and saving a name
needs a form token that changes every boot, which blocks cross-site requests. Idle connections time
out after ten seconds.

To build, set up the tools as described in [BUILDING.md](../BUILDING.md) and run build.bat in this
folder. mbedTLS and the GoldHEN SDK each have a header named common.h, which collide on Windows, so
the mbedTLS sources are compiled without the GoldHEN include path. To refresh the root certificates,
run tools/gen_ca_bundle.py.
