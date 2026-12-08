# Just Dance 2021 on PS4 — from PSN error to phone scoring (full guide)

This takes you from a **jailbroken PS4 with Just Dance 2021 showing the PSN/online error**
all the way to **playing online on JDMO and scoring with the official Just Dance Controller
app on your phone — no PC, no real PSN account.**

It has two parts:

- **Part 1 — Get Just Dance online (JDMO).** Fixes the PSN error so World Dance Floor works.
- **Part 2 — Phone pairing.** Lets the official phone app pair to your console and score.

You must finish Part 1 first. Part 2 does nothing on its own.

---

## What's in this repo

| File | Part | What it is |
| --- | --- | --- |
| `jdmo_npfix.prx` | 1 | In‑game plugin that clears the PSN error and connects to JDMO (release download) |
| `jdmo_minter.pkg` | 1 | The console‑login app (release download; see Step 1.3) |
| `jdpair.prx` | 2 | The phone‑pairing plugin — **you build this yourself** (see [`jdpair/README.md`](../jdpair/README.md)) |
| `certs/gen-certs.sh` | 2 | Generates **your own** pairing certificate + CA to build jdpair with |
| This file | — | The tutorial |

> `jdmo_npfix.prx` and `jdmo_minter.pkg` are prebuilt downloads on the release. **`jdpair.prx` is not
> shipped** — you generate your own certificate and build it yourself (Part 2). That's deliberate:
> installing a CA someone else made would make your phone trust them for every HTTPS site, so everyone
> uses their own.

---

## What you need

- A **jailbroken PS4 on firmware 9.00** with **GoldHEN** installed and working.
- **Just Dance 2021** installed.
- A way to copy files to the PS4 over your network — **FTP** (GoldHEN has an FTP server built in).
- A **phone** (iOS or Android) on the **same Wi‑Fi** as the PS4, with the official
  **"Just Dance Controller"** app installed.
- A web browser (used once, during JDMO setup).

> Turning on FTP: on the PS4, open **GoldHEN Settings → enable FTP Server**. It shows an
> **IP address** and **port** (usually **2121**). Connect to that from an FTP app like
> **FileZilla** on a PC. You'll use this to drop files into `/data/...` on the console.

---

# PART 1 — Get Just Dance online (JDMO)

JDMO ("Just Dance Melody Online") is the community server that replaces Ubisoft's dead
online service. This part gets your game connected to it, which is what clears the PSN error.

### 1.1 — Do JDMO's base setup + make an account

1. Go to **c0llydoll.com** and follow the **official JDMO tutorial** (c0llydoll.com/tutorial)
   for the **base DNS/server setup**. This is the standard JDMO step everyone does — it points
   the game's online traffic at the JDMO server. Do that first.
2. On the same site, **create a JDMO Hub account** (just an email + password).

*(These two steps are JDMO's own onboarding — if you get stuck there, the JDMO Discord/site is
the place for help. The pieces below sit on top of a working JDMO base setup.)*

### 1.2 — Install the npfix plugin (removes the PSN error)

`jdmo_npfix.prx` is the in‑game plugin that spoofs the PSN sign‑in state so the game stops
throwing the online/PSN error and talks to JDMO instead.

1. Over FTP, copy **`jdmo_npfix.prx`** into **`/data/GoldHEN/plugins/`**.
2. Open **`/data/GoldHEN/plugins.ini`** and add it under the Just Dance title **`[CUSA23976]`**:
   ```
   [CUSA23976]
   /data/GoldHEN/plugins/jdmo_npfix.prx
   ```
3. Save it back and **restart the PS4** so the plugin loads.

### 1.3 — Install the Minter app + log your console in

The **JDMO Minter** is a home‑screen app that signs your console into JDMO and saves a fresh
"ticket" the game needs. After a one‑time setup it does this automatically every launch.

1. Install **`jdmo_minter.pkg`** like any homebrew (GoldHEN **Debug Settings → Package Installer**,
   or your usual installer). You'll get a **JDMO Minter** app on the home screen.

2. **Get your Hub token (one time only).** On a PC/phone browser, log in at **c0llydoll.com**, then:
   - Press **F12** to open developer tools and click the **Console** tab.
   - Paste this and press Enter — it copies your token straight to the clipboard:
     ```js
     copy(localStorage.getItem('authToken'))
     ```
     (To just see it instead, run `localStorage.getItem('authToken')` — it's the long `ey…`
     value with two dots in it.)
   - Paste the token into a plain text file named **exactly** `jdmo_authtoken.txt` — **just the
     token on one line**, no quotes, no spaces, no blank line after it.

3. Over FTP, copy `jdmo_authtoken.txt` into **`/data/`** (so it's `/data/jdmo_authtoken.txt`).

4. Launch **JDMO Minter**. On this first run it uses that token to **register a passkey that lives
   on your PS4**, and you'll see "passkey registered on this PS4", then "fresh ticket saved —
   launch Just Dance now!", and it returns to the home screen.

> **What just happened (and why you only copy the token once):**
> The Minter turns your console into its own login device. On the **first** run it uses the token
> above to register a **software passkey** with JDMO — it generates a key *on the PS4* and saves it
> as `/data/jdmo_pk.bin` (+ `jdmo_cred.bin`, `jdmo_uh.txt`). From then on, **every** run logs in
> with that passkey (no browser, no token, no captcha), pulls a fresh login token, and saves a
> fresh game ticket to `/data/jdmo_ticket.txt` that the game reads. So after this one setup you
> **never touch the website or the token again** — just run the Minter before you play.
>
> The token from step 2 **expires**, but that only matters for this one-time registration. If you
> ever need to re-register (e.g. you wipe `/data/` or reinstall), grab a fresh token the same way.
> If a run ever fails, check `/data/jdmo_minter.log`.

### 1.4 — Confirm online

Launch **Just Dance 2021 → World Dance Floor**. You should be online as your JDMO name, with
**no PSN error**. If this works, Part 1 is done.

> Everyday use from now on: run **JDMO Minter** (a couple of seconds, closes itself), then
> launch Just Dance. No token or PC ever again.

---

# PART 2 — Phone pairing (official Just Dance Controller app)

Now add the phone‑pairing plugin so the official app pairs to your console and scores, with no PC.
Unlike Part 1's prebuilt plugins, **you build `jdpair.prx` yourself and use your own certificate** —
full steps are in [`jdpair/README.md`](../jdpair/README.md), summarized here.

### 2.1 — Build and install the pairing plugin

1. **Generate your certificate + build the plugin** (one time). In **Git Bash**, from the repo root:
   ```sh
   bash certs/gen-certs.sh
   ```
   This writes **your own** CA (`certs/ca_cert.pem`) and `jdpair/source/certs.h`. Then set
   `OO_PS4_TOOLCHAIN` and `GOLDHEN_SDK` and run **`jdpair/build.bat`** → produces **your own**
   `jdpair.prx`. First-time setup — where to download the OpenOrbis toolchain, LLVM and the GoldHEN
   SDK, and the one-time SDK build — is in [`BUILDING.md`](../BUILDING.md).
2. Over FTP, copy **your `jdpair.prx`** into **`/data/GoldHEN/plugins/`**.
3. In **`/data/GoldHEN/plugins.ini`**, add it under the **same `[CUSA23976]`** section, next to npfix:
   ```
   [CUSA23976]
   /data/GoldHEN/plugins/jdmo_npfix.prx
   /data/GoldHEN/plugins/jdpair.prx
   ```
4. Save and **restart the PS4**.

### 2.2 — Trust your certificate on your phone

Install **your own `certs/ca_cert.pem`** — the one `gen-certs.sh` generated in Step 2.1 — as a
trusted CA. **Only ever install a `ca_cert.pem` you generated yourself; never one someone else gave you.**

- **iPhone:** send the file to the phone and open it → install the profile
  (Settings → General → VPN & Device Management). Then **turn it on**:
  Settings → General → About → **Certificate Trust Settings** → enable full trust for
  **"JD Pairing CA"**.
- **Android:** Settings → Security → **Encryption & credentials → Install a certificate →
  CA certificate** → pick the file. *(If pairing later fails at the TLS step, your Android app
  may ignore user CAs — manual code pairing in the app usually still works.)*

### 2.3 — Point the phone's DNS at the PS4

Find the PS4's IP: **PS4 → Settings → Network → View Connection Status**.

- **iPhone:** Wi‑Fi → (your network) → **Configure DNS → Manual** → remove what's there,
  add the **PS4 IP**.
- **Android:** Wi‑Fi → (your network) → **IP settings = Static** → fill IP address (a free one
  on your LAN), Gateway (your router), Prefix length **24**, **DNS 1 = PS4 IP**, leave DNS 2 blank.

Your internet keeps working — only `prod.just-dance.com` is redirected to the console; everything
else is forwarded normally.

### 2.4 — Pair and play

1. Launch **Just Dance 2021** and open the **phone‑pairing screen** in the game.
2. Open the **Just Dance Controller** app and pair — **typing the on‑screen code works reliably.**
3. You should be scoring. **More than one phone can pair** (iPhone + Android together) — pair
   them **one at a time**.

---

## Troubleshooting

- **Still PSN error in‑game:** Part 1 isn't fully working. Re‑check the JDMO base setup
  (c0llydoll.com/tutorial), that `jdmo_npfix.prx` is in `plugins.ini`, and run the Minter again.
  Minter log: `/data/jdmo_minter.log`.
- **Phone won't pair:** check the pairing plugin's log on the PS4 at **`/data/jdpair.log`**. A
  healthy run shows `bind :53 OK`, `bind :443 OK`, `tls: up on :443 - ready!`, then
  `pairing-info` lines when you pair. Send that log if stuck.
- **No `tls:` lines at all when pairing:** the phone's DNS isn't pointing at the PS4 (redo 2.3),
  or the app isn't trusting the cert (redo 2.2).
- **Different Just Dance version:** if your game isn't `CUSA23976`, use your title's ID for the
  `plugins.ini` section.

## When you're done

- Remove **"JD Pairing CA"** from the phone's trusted certificates and set the phone's DNS back to
  automatic.
- Your CA/leaf keys only ever lived on your build machine. Once pairing works you can delete
  `certs/ca_key.pem`, `certs/leaf_key.pem`, and `jdpair/source/certs.h` — the leaf key is already
  compiled into your `jdpair.prx`, so nothing breaks. Rerun `gen-certs.sh` if you ever rebuild.
- **Never share your `ca_cert.pem` or your built `jdpair.prx`.** Both are tied to your private key;
  anyone else should generate and build their own.

---

*Part 1 (JDMO base + npfix + minter) is the standard JDMO setup — get those files and help from
the JDMO community (c0llydoll.com). Part 2 (jdpair) is the add‑on in this repo, built from source.*
