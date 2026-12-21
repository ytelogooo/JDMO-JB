# jdpair

The phone pairing part of JDMO-JB. It lets the official Just Dance Controller app pair with Just
Dance 2021 on JDMO.

The phone app looks up prod.just-dance.com and asks it for the console's pairing details. jdpair
answers that on the local network. A DNS server on port 53 answers IPv4 lookups for
prod.just-dance.com with the console's address and every other lookup type for that name with an
empty answer, so a phone can't reach the real server another way. Other names are forwarded to
1.1.1.1 over a connected socket and the reply must match the query's ID. Several workers share the
port, so one slow lookup doesn't hold up the rest, and only devices on the LAN are answered. An HTTPS server on port 443
relays the pairing request to JDMO over TLS, verified against the bundled Mozilla root certificates,
and points the reply's pairingUrl at the console. After that the phone talks directly to the game's
own scoring socket. A small web page on port 80 offers the certificate download, a check of the
phone's setup and the in-game name form, and the game shows its address in a PS4 notification at
startup.

The iPhone profile also carries a DNS settings payload: while on Wi-Fi, iOS sends lookups for
prod.just-dance.com, and nothing else, to the console over DNS over TLS on port 853, so iPhones
need no manual DNS change. That listener answers only the pairing host and refuses every other name.
It uses the same certificate as the relay, and since this mbedTLS build has no thread support, it
shares the relay's thread: each connection is closed once the phone goes quiet, and a silent client is
dropped after four seconds. The profile is built per request with the console's current IP.

On first run the plugin generates a certificate authority and a prod.just-dance.com certificate on
the console. No key ships in the .prx, so the prebuilt release is safe to share. The CA's private
key is discarded as soon as the certificate is signed, and the certificate's key never leaves /data.
Older versions kept the CA key in /data; it is deleted at startup. Because iOS rejects server
certificates valid for more than 825 days, the certificate is valid for 800 days from the console's
clock. Without the CA key it can't be re-signed, so 30 days before it expires (or if an older,
longer-lived one is found) the plugin makes a new CA and certificate, and the phone is set up again.
The CA carries a critical name constraint for just-dance.com, so a phone that trusts it only trusts
it for Just Dance pairing. To start over, delete /data/jdpair_* and launch the game, then install the
new certificate on the phone.

The setup page loads Ubisoft Sans and Mark Pro Bold from OnlineWebFonts (onlinewebfonts.com) and falls back to the
phone's system font when that site can't be reached.

Requests and replies are rewritten in bounded buffers and oversized input is rejected. The web page
only accepts requests addressed to the console's IP, which blocks DNS rebinding (the one exception
is a static 1x1 image used by the setup check), and saving a name
needs a form token that changes every boot, which blocks cross-site requests. Every phone connection
has a time limit for what it sends (ten seconds, four for encrypted DNS), and a peer closing early
can't raise SIGPIPE. The SDK's sys/socket.h has
Linux's numbers for the socket options, so the plugin defines the FreeBSD values the PS4 kernel
expects. Each launch starts a fresh log, capped at 512 KB.

Pairing is skipped when /data/jdmo_nopair exists.

It is built into jdmo_jb.prx together with the sign-in part; see [BUILDING.md](../BUILDING.md).
mbedTLS and the GoldHEN SDK each have a header named common.h, which collide on Windows, so the
mbedTLS sources are compiled without the GoldHEN include path. To refresh the root certificates, run
tools/gen_ca_bundle.py.
