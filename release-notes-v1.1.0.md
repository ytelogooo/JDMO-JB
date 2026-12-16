# JDMO-JB v1.1.0

Phone pairing is now plug-and-play. The big change: **`jdpair.prx` no longer needs building your
own certificate** — it generates one on the console and is shipped prebuilt like the other plugins.

## Highlights

- **`jdpair.prx` is now a prebuilt download, and keyless.** The plugin generates a CA + leaf
  certificate **on the console** the first time it runs, unique to that PS4, with the private key
  never leaving it. Nothing secret is compiled into the `.prx`, so the prebuilt binary is safe for
  everyone to use — no OpenSSL, no `gen-certs.sh`, no toolchain required just to pair.
- **One-tap certificate install.** The plugin serves its CA over a small web page on port 80 — open
  `http://<console-ip>/` on the phone and install it (iOS `.mobileconfig` profile, or raw cert on
  Android). No more copying `ca_cert.pem` around by hand.
- **Scoped trust.** The generated CA is name-constrained to `just-dance.com`, so even on your phone
  it can only vouch for Just Dance pairing traffic — not other sites.
- **Configurable in-game name.** Pick the name shown on the JDMO scoreboard — either from your phone
  at `http://<console-ip>/name`, or by FTP'ing it into `/data/jdmo_name.txt`. (`jdmo_npfix` v1.47 /
  `jdpair` v2.02.)

## Upgrading from v1.0.0

- Replace `jdpair.prx` with the new one, launch Just Dance once (it generates its certs), then
  install the cert from `http://<console-ip>/` on your phone. You can remove any old hand-made
  "JD Pairing CA" from the phone first.
- The old `certs/` folder and `gen-certs.sh` are gone — they're no longer needed.

## Assets

- `jdmo_npfix.prx` — clears the PSN/online error, connects the game to JDMO.
- `jdmo_minter.pkg` — logs the console into JDMO and mints its session ticket.
- `jdpair.prx` — phone-pairing redirect (self-generating certs).

See [docs/TUTORIAL.md](docs/TUTORIAL.md) for the full walkthrough.
