# jdpair — phone-pairing plugin

`jdpair.prx` runs on the console and redirects the official Just Dance Controller app's
`prod.just-dance.com` traffic to your PS4, so the phone can pair and score with no PC.

To do that it terminates TLS for `prod.just-dance.com`, which means your phone has to trust the
certificate it presents. **The plugin generates that certificate itself, on the console, the first
time it runs** — a CA + leaf unique to your PS4 — and serves the CA back to you over a small web
page so the phone can install it. You don't generate anything on a PC, and there's no secret baked
into the `.prx`.

> ## Why this is safe to share, and why the old build-your-own step is gone
>
> Installing a root CA on a phone makes it trust that CA. If everyone installed the **same** CA,
> whoever held its private key could impersonate sites to all of them. jdpair avoids that entirely:
>
> - **Each console generates its own unique CA**, on first boot, and the private key never leaves
>   that console. Your phone ends up trusting *your* PS4 and nobody else's.
> - **The `.prx` contains no key**, so the prebuilt one on [Releases](../../releases) is safe to
>   download and share — every install still makes its own keys.
> - The generated CA is **name-constrained to `just-dance.com`**, so even on your own phone it can
>   only vouch for Just Dance pairing traffic — not your bank, email, or anything else.

---

## Using it (the easy path)

1. Download **`jdpair.prx`** from [Releases](../../releases) and FTP it to
   `/data/GoldHEN/plugins/jdpair.prx`.
2. Add it to `/data/GoldHEN/plugins.ini` under your Just Dance title (next to `jdmo_npfix.prx`):
   ```
   [CUSA23976]
   /data/GoldHEN/plugins/jdmo_npfix.prx
   /data/GoldHEN/plugins/jdpair.prx
   ```
3. Launch Just Dance **once** (no PS4 restart needed — GoldHEN reads `plugins.ini` at game launch;
   fully close the game first if it's already running). On this first run the plugin generates its
   certificate (`certs: generated and saved` in `/data/jdpair.log`).
4. On the phone, open **`http://<console-ip>/`** in a browser and install the certificate it offers
   (iOS profile, or the raw cert on Android), then trust it. Point the phone's DNS at the PS4.
5. Pair in the Just Dance Controller app.

The full walkthrough with the phone-side steps is in [../docs/TUTORIAL.md](../docs/TUTORIAL.md).

What the plugin writes to `/data` on first run (all unique to this console):

| File | What it is | Keep it? |
|------|-----------|----------|
| `jdpair_ca.pem` | The CA's **public** cert — this is what you install on the phone (served at `http://<console-ip>/ca.pem`) | Lives on the console |
| `jdpair_ca_key.pem` | The CA's **private** key | **Never leaves the console** |
| `jdpair_leaf.pem` / `jdpair_leaf_key.pem` | The leaf cert/key for `prod.just-dance.com` | Private, on the console |
| `jdpair_ca.mobileconfig` | iOS install profile (served at `http://<console-ip>/ca.mobileconfig`) | Regenerated each boot |

To start over with fresh keys, delete those `/data/jdpair_*` files and launch the game again (then
re-install the new CA on the phone).

---

## Building from source (optional)

The prebuilt `.prx` on Releases is keyless and works for everyone, so you rarely need this. If you
want to build it yourself, first-time setup — the OpenOrbis toolchain, LLVM, and the one-time
GoldHEN SDK build — is in [../BUILDING.md](../BUILDING.md). Then, with `OO_PS4_TOOLCHAIN` and
`GOLDHEN_SDK` set:

```bat
build.bat
```

Output: **`jdpair.prx`**. No certificate step, no `certs.h` — the plugin makes its own certs on the
console at runtime.

> **Why the build looks the way it does:** jdpair bundles mbedTLS for the TLS server and on-console
> certificate generation. mbedTLS has its own `common.h` and GoldHEN's SDK has `Common.h`; on
> case-insensitive Windows those collide, so the mbedTLS files are compiled **without** the GoldHEN
> include path and only `main.c` gets it. The script handles this — just don't "simplify" the
> include paths.
