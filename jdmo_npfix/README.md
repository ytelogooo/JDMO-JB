# jdmo_npfix

The online sign-in part of JDMO-JB. It lets Just Dance 2021 play online on JDMO without a PSN
sign-in.

The game's PSN sign-in, auth-code and Web API calls are answered locally, so the game believes it is
signed in. On first launch, the JDMO Hub token in /data/jdmo_authtoken.txt authorises registering a
WebAuthn passkey whose key is generated on the console. On every launch after that, the plugin signs
in with the passkey, stores a fresh token, exchanges it for a JDMO game ticket, and sends that ticket
in place of the PSN token in the game's Ubisoft session request.

Requests to the Hub reuse an HTTP context the game has already set up with SSL, and are only sent if
the console's CA store verifies the server certificate.

Files in /data:

- jdmo_authtoken.txt: the Hub token, placed once by the user and refreshed every launch
- jdmo_pk.bin, jdmo_cred.bin, jdmo_uh.txt: the passkey key, credential ID and user handle
- jdmo_name.txt: optional in-game name
- jdmo_npfix.log: the log, with tokens, tickets, session keys and the public IP redacted

It is built into jdmo_jb.prx together with the pairing part; see [BUILDING.md](../BUILDING.md).
ECDSA comes from [micro-ecc](uecc) (BSD-2-Clause).
